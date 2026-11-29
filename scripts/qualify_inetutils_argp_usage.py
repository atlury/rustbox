#!/usr/bin/env python3
"""Count, compile and verify the GNU argp help traversal for each selected Inetutils engine."""
# SPDX-License-Identifier: LGPL-3.0-or-later
import argparse
import fcntl
import subprocess
import sys
from pathlib import Path

from build_ffi_cohort import (BOUNDED_CMSG, INETUTILS_USAGE, LEAF_LAYOUTS, SOCKET_LAYOUTS,
                              UNUSED_LAYOUTS, build, literal_pass)
from qualify_ffi_cohort import remaining_passes
from qualify_projected_archives import checked_executable
from select_ffi_literal_batch import save_recount
from test_inetutils_argp_usage import CANONICAL, FIXTURE, HELPER
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import ROOT, digest, read, write_result

ORACLE = ROOT / "evidence/inetutils-argp-usage-oracle.json"


def checked_oracle():
    data = read(ORACLE)
    compilers = data["compilers"]
    if (data["helper_sha256"] != digest(HELPER) or data["canonical_sha256"] != CANONICAL
            or data["probe_sha256"] != digest(FIXTURE / "probe.rs") or data["fixture_sha256"] != digest(FIXTURE / "compare.c")
            or set(compilers) != {rust + "/" + cc for rust in ("1.99.0", "nightly-2023-04-15") for cc in ("gcc", "clang")}
            or any((v["usage_outputs"], v["first_short"], v["first_long"], v["memcheck"]) != (4096, 10236, 10236, True)
                   for v in compilers.values()) or len({v["bytes_compared"] for v in compilers.values()}) != 1):
        raise ValueError("incomplete canonical GNU argp oracle")
    return digest(ORACLE)


def inputs(control, previous):
    base = read(previous)
    if base["parent_link_sha256"] != digest(control):
        raise ValueError("Inetutils selection belongs to another control")
    return base, read(control)


def facts(row):
    result = row["ffi_passes"][INETUTILS_USAGE]["facts"]
    if (set(result["modules"]) != {"src/lib/argp_help.rs"} or result["canonical_sha256"] != CANONICAL
            or result["helper_sha256"] != digest(HELPER) or result["raw_pointer_types_removed"] <= 0):
        raise ValueError("missing bounded argp traversal in selected module")
    return result


@census_scanners()
def rank(control, previous):
    base, release = inputs(control, previous)
    rows = {}
    for key in release["source_library_sha256"]:
        if Path(key).parts[2] != "inetutils-2.8":
            continue
        parent = base["archives"].get(key, {}).get("pilot")
        if remaining_passes(parent, [INETUTILS_USAGE]):
            trial = build(control, key, parent, [INETUTILS_USAGE])
            rows[key] = dict(facts(trial), parent_sha256=trial["ffi_passes"][INETUTILS_USAGE]["before"],
                             candidate_sources_sha256=trial["candidate_sources_sha256"])
    return dict(control_sha256=digest(control), selection_sha256=digest(previous), archives=rows,
                pointer_types=sum(r["raw_pointer_types_removed"] for r in rows.values()))


def recipe(control, base, release, key):
    if key not in release["source_library_sha256"] or Path(key).parts[2] != "inetutils-2.8":
        raise ValueError("unknown Inetutils archive")
    parent = base["archives"].get(key, {}).get("pilot")
    order = remaining_passes(parent, [literal_pass(release, key), LEAF_LAYOUTS,
                                      BOUNDED_CMSG, SOCKET_LAYOUTS, INETUTILS_USAGE])
    if INETUTILS_USAGE not in order:
        raise ValueError("archive already contains bounded argp traversal")
    order.append(UNUSED_LAYOUTS)
    row = build(control, key, parent, order)
    facts(row)
    return parent, order, row


@census_scanners()
def preview(control, previous):
    base, release = inputs(control, previous)
    archives = {}
    for key in sorted(release["source_library_sha256"]):
        if Path(key).parts[2] != "inetutils-2.8":
            continue
        current = base["archives"].get(key, {}).get("pilot")
        if not remaining_passes(current, [INETUTILS_USAGE]):
            continue
        parent, order, row = recipe(control, base, release, key)
        archives[key] = dict(candidate_sources_sha256=row["candidate_sources_sha256"], order=order,
                             traversal=facts(row)["raw_pointer_types_removed"],
                             gain=row["raw_pointer_types_removed"] - (parent["raw_pointer_types_removed"] if parent else 0))
    return dict(control_sha256=digest(control), selection_sha256=digest(previous), archives=archives,
                traversal=sum(v["traversal"] for v in archives.values()), gain=sum(v["gain"] for v in archives.values()))


@census_scanners()
def cold(control, previous, key, store):
    base, release = inputs(control, previous)
    parent, order, row = recipe(control, base, release, key)
    store.mkdir(parents=True, exist_ok=True)
    folder = store / (Path(key).stem + "-" + row["candidate_sources_sha256"][:16])
    with folder.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not folder.exists():
            build(control, key, parent, order, folder)
        if read(folder / "pilot.json") != dict(row, candidate_sha256=digest(folder / Path(key).name)):
            raise ValueError("compiled GNU argp archive differs from its source replay")
    return folder


def group_build(control, previous, empty, link_log, store, group, keys):
    checked_oracle()
    if not keys or len(set(keys)) != len(keys) or read(empty)["archives"]:
        raise ValueError("group requires distinct Inetutils archives and an empty control selection")
    group.mkdir(parents=True, exist_ok=True)
    flags = []
    for key in keys:
        folder = cold(control, previous, key, store)
        receipt = read(folder / "pilot.json")
        flags.extend(["--identical" if receipt["control_sha256"] == receipt["candidate_sha256"] else "--replace", folder])
    subprocess.run([sys.executable, "-B", ROOT / "scripts/qualify_package_rebuilds.py", control,
                    empty, link_log, group, "--linux-archive-cache", *flags], check=True)
    linked, commands = checked_executable(control, group / "selection.json", group / "verified.json", group / "linked/rustbox")
    if set(linked) != set(keys):
        raise ValueError("linked Inetutils archive set differs from the requested group")
    names = sorted(Path(k).name.removeprefix("lib").removesuffix("_audit.a") for k in keys)
    if not (group / "usage.json").is_file():
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", "-v", f"{group.resolve()}:/results",
                        "-v", "rustbox-inetutils-2.8:/rustbox-inetutils:ro", "-w", "/work",
                        "rustbox-e2fsprogs:2026-11-24", "python3", "-B", "scripts/test_inetutils_usage_commands.py",
                        "/results/linked/rustbox", commands["binary_sha256"], "/results/usage.json", *names], check=True)
    return verified_usage(group, names, commands["binary_sha256"])


def verified_usage(group, names, binary):
    from test_inetutils_usage_commands import MARGINS
    baseline = read(ROOT / "evidence/inetutils-argp-usage-commands-control.json")
    current = read(group / "usage.json")
    expected = {f"{cc}/{name}/{margin}/{mode}" for name in names for cc in ("gcc", "clang")
                for mode in ("applet", "subcommand") for margin in MARGINS}
    canonical = {f"{cc}/{name}" for name in names for cc in ("gcc", "clang")}
    if (current["binary_sha256"] != binary or current["comparisons"] != len(expected)
            or current["cases"] != {k: baseline["cases"][k] for k in expected}
            or current["canonical_sha256"] != {k: baseline["canonical_sha256"][k] for k in canonical}
            or not current["driver_sha256"] == baseline["driver_sha256"] == digest(ROOT / "scripts/test_inetutils_usage_commands.py")
            or not current["margins"] == baseline["margins"] == list(MARGINS)):
        raise ValueError("GNU usage comparisons differ from canonical control coverage")
    return current


def enroll(control, previous, group, output):
    oracle = checked_oracle()
    base, release = inputs(control, previous)
    linked, commands = checked_executable(control, group / "selection.json", group / "verified.json", group / "linked/rustbox")
    for cc in ("gcc", "clang"):
        if commands["suites"]["inetutils-" + cc]["passed"] != 133:
            raise ValueError("incomplete Inetutils canonical command suite")
    selected, replacements = base["archives"].copy(), {}
    for key, item in linked.items():
        row = item["pilot"]
        if INETUTILS_USAGE not in row.get("ffi_order", ()):
            continue
        result = facts(row)
        folder = ROOT / item["directory"]
        if (read(folder / "pilot.json") != row or digest(folder / Path(key).name) != row["candidate_sha256"]
                or release["source_library_sha256"][key] != row["control_sha256"] or Path(key).parts[2] != "inetutils-2.8"):
            raise ValueError("selected Inetutils archive differs from linked inputs")
        old = selected.get(key, {}).get("pilot")
        if old != row.get("ffi_parent") and (not old or old["candidate_sources_sha256"] not in
                                              {v["after"] for v in row["ffi_passes"].values()}):
            continue
        gain = row["raw_pointer_types_removed"] - (old["raw_pointer_types_removed"] if old else 0)
        if gain > 0:
            selected[key] = item
            replacements[key] = dict(gain=gain, argp_gain=result["raw_pointer_types_removed"],
                                     candidate_sha256=row["candidate_sha256"], pilot_sha256=digest(folder / "pilot.json"))
    engines = [Path(k).name.removeprefix("lib").removesuffix("_audit.a") for k, item in linked.items()
               if INETUTILS_USAGE in item["pilot"].get("ffi_order", ())]
    verified_usage(group, engines, commands["binary_sha256"])
    return save_recount(control, previous, output, base, selected, replacements,
                        dict(oracle_sha256=oracle, usage_sha256=digest(group / "usage.json"), linked_commands_sha256=digest(group / "verified.json")))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    for mode in ("rank", "preview", "cold", "group", "enroll"):
        command = modes.add_parser(mode)
        for name in ("control", "previous"):
            command.add_argument(name, type=Path)
        if mode == "cold":
            command.add_argument("archive")
        if mode == "enroll":
            command.add_argument("group", type=Path)
        if mode == "group":
            for name in ("empty", "link_log", "store"):
                command.add_argument(name, type=Path)
        command.add_argument("output", type=Path)
        if mode == "group":
            command.add_argument("archives", nargs="+")
    a = cli.parse_args()
    if a.mode == "rank":
        write_result(a.output, rank(a.control, a.previous))
    elif a.mode == "preview":
        write_result(a.output, preview(a.control, a.previous))
    elif a.mode == "cold":
        print(cold(a.control, a.previous, a.archive, a.output))
    elif a.mode == "group":
        group_build(a.control, a.previous, a.empty, a.link_log, a.store, a.output, a.archives)
    else:
        enroll(a.control, a.previous, a.group, a.output)
