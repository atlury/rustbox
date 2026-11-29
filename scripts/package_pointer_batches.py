#!/usr/bin/env python3
"""Plan 100-name Coreutils and util-linux pointer batches using complete compiler archives."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from collections import Counter
import json
from pathlib import Path

from grouped_small_batches import PACKAGES, ROOT, batch_name, read


def package_groups():
    registry = read(ROOT / "upstream/applets.json")["upstreams"]
    release = read(ROOT / "evidence/rustbox-multicall.json")
    exclusions = set(release["scope"]["excluded"])
    cases = {row["batch"]: row["result"]["cases"] for row in release["batch_differential"]["records"]}
    queue = []
    dispatched = set()
    for version, package in PACKAGES.items():
        archives = {"true-false": ["true", "false"]} if package == "coreutils" else {}
        for path in sorted((ROOT / "batches").glob(package + "-small-*.json")):
            manifest = read(path)
            archives[manifest["name"]] = [n for n in manifest["applets"] if n not in exclusions]
        names = Counter(n for group in archives.values() for n in group)
        expected = {n for n, row in registry[package].items() if row["stage"] == "canonical-parity"}
        if (set(names) != expected or any(v != 1 for v in names.values())
                or len(expected) != release["dispatch"][package.replace("-", "_") + "_applets"]):
            raise ValueError(f"{package} manifests and public integration inventory disagree")
        # Pick whole archives that reach 100. Preserve manifest order when
        # several subsets fit, so early small-utility batches are preferred.
        remaining = list(archives)
        while remaining:
            target = min(100, sum(len(archives[k]) for k in remaining))
            subsets = {0: ()}
            for key in remaining:
                for size, chosen in list(subsets.items()):
                    new_size = size + len(archives[key])
                    if new_size <= target and new_size not in subsets:
                        subsets[new_size] = (*chosen, key)
            if target not in subsets:
                raise ValueError(f"{package} cannot form a {target}-name group of complete archives")
            selected = subsets[target]
            public = {n for k in selected for n in archives[k]}
            if package == "util-linux" and "kill" in public:
                public.remove("kill")
                public.add("util-linux-kill")
            if len(public) != target or dispatched.intersection(public):
                raise ValueError("a multicall dispatch name occurs twice in the package queue")
            dispatched.update(public)
            queue.append(dict(package=version, public_names=sorted(public), archives=list(selected),
                              canonical_cases_per_compiler=sum(cases[k] for k in selected)))
            remaining = [k for k in remaining if k not in selected]
    return queue


def compiler_keys(control, group):
    release = read(control)
    if "util-linux-kill" in group["public_names"]:
        owners = release["public_name_precedence"]
        if owners["kill"] != "GNU Coreutils" or owners["util-linux-kill"] != "util-linux":
            raise ValueError("kill dispatch differs from the selected input executable")
    keys = {batch_name(k): k for k in release["source_library_sha256"] if batch_name(k) in group["archives"]}
    if len(keys) != len(group["archives"]):
        raise ValueError("package group lacks a production compiler archive")
    return [keys[n] for n in group["archives"]]


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--control", type=Path, help="also resolve each manifest to its production archive")
    cli.add_argument("--check", type=Path, help="verify the saved queue against the current inventories")
    args = cli.parse_args()
    groups = package_groups()
    if args.check and read(args.check) != groups:
        cli.error("saved queue differs from the package manifests")
    if args.control:
        for group in groups:
            group["compiler_inputs"] = compiler_keys(args.control, group)
    print(json.dumps(groups, indent=2))
