#!/usr/bin/env python3
"""Cold-build and enroll util-linux exclusive-option borrows with compatible compiler cleanups."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
import fcntl
from pathlib import Path
import subprocess

from build_ffi_cohort import DEAD_BLOCKS, EXCLUSIVE_OPTIONS, UNUSED_LAYOUTS, build
from grouped_small_batches import batch_name
from qualify_ffi_cohort import remaining_passes
from select_ffi_literal_batch import save_recount
from test_util_linux_exclusive import CANONICAL, CASES, HELPER, TEST
from verify_unused_type_rebase import ROOT, digest, read, write_result

ORACLE = ROOT/"evidence/util-linux-exclusive-options-oracle.json"


def checked_oracle():
    ref = read(ORACLE)
    expected = {r+"/"+cc:dict(compared=CASES,memcheck=CASES) for r in ("1.99.0","nightly-2023-04-15") for cc in ("gcc","clang-18")}
    if (ref["compilers"] != expected or ref["helper_sha256"] != digest(HELPER) or ref["canonical_function_sha256"] != CANONICAL
            or ref["driver_sha256"] != digest(TEST/"compare.c") or ref["probe_sha256"] != digest(TEST/"probe.rs")):
        raise ValueError("util-linux comparison and production source differ")
    return digest(ORACLE)


def order(parent):
    return [EXCLUSIVE_OPTIONS,*remaining_passes(parent,[DEAD_BLOCKS]),UNUSED_LAYOUTS]


def facts(row):
    parent = row.get("ffi_parent")
    if row["ffi_order"] != order(parent) or Path(row["archive"]).parts[2] != "util-linux-2.42.4" or not batch_name(row["archive"]):
        raise ValueError("unexpected compiler recipe for util-linux exclusive options")
    before = (parent or {}).get("candidate_sources_sha256",row["parent_sources_sha256"])
    gains = {}
    for name in row["ffi_order"]:
        stage = row["ffi_passes"][name]
        if stage["before"] != before:
            raise ValueError("disconnected util-linux source transformations")
        before = stage["after"]
        gains[name] = stage["facts"]["raw_pointer_types_removed"]
    opts = row["ffi_passes"][EXCLUSIVE_OPTIONS]["facts"]
    if (before != row["candidate_sources_sha256"] or sum(gains.values()) != row["raw_pointer_types_removed"]-(parent or {}).get("raw_pointer_types_removed",0)
            or not opts["modules"] or opts["canonical_sha256"] != CANONICAL or opts["helper_sha256"] != digest(HELPER)
            or gains[EXCLUSIVE_OPTIONS] != sum(4+2*r["calls"] for r in opts["modules"].values())
            or any(r["groups"]<1 or r["calls"]<1 or r["raw_pointer_types_removed"]!=4+2*r["calls"] for r in opts["modules"].values())):
        raise ValueError("util-linux compiler recount and bounded group traversal disagree")
    return dict(gain=sum(gains.values()),passes=gains,modules=opts["modules"])


def batch(control, selection, store, ledger, keys):
    oracle = checked_oracle()
    snapshot = read(selection)
    pins = dict(control_sha256=digest(control),selection_sha256=digest(selection),keys=sorted(keys),oracle_sha256=oracle)
    if snapshot["parent_link_sha256"] != digest(control) or not keys or len(set(keys))!=len(keys):
        raise ValueError("missing or conflicting util-linux archive inputs")
    result = read(ledger) if ledger.is_file() else dict(inputs=pins,verified={},failures={})
    if result["inputs"] != pins:
        raise ValueError("util-linux batch ledger belongs to a different compiler selection")
    store.mkdir(parents=True,exist_ok=True)
    for key in keys:
        try:
            parent = snapshot["archives"].get(key,{}).get("pilot")
            passes = order(parent)
            expected = build(control,key,parent,passes)
            info = facts(expected)
            folder = store/(Path(key).stem+"-"+expected["candidate_sources_sha256"][:16])
            with folder.with_suffix(".lock").open("a") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                if not folder.exists():
                    build(control,key,parent,passes,folder)
                sha = digest(folder/Path(key).name)
                if read(folder/"pilot.json") != dict(expected,candidate_sha256=sha):
                    raise ValueError("Linux archive does not reproduce the util-linux compiler sources")
            result["verified"][key] = dict(directory=str(folder.resolve().relative_to(ROOT)),pilot_sha256=digest(folder/"pilot.json"),
                                           archive_sha256=sha,**info)
            result["failures"].pop(key,None)
        except (OSError,ValueError,subprocess.CalledProcessError) as error:
            result["failures"][key]=str(error)
            result["verified"].pop(key,None)
        write_result(ledger,result)
    return not result["failures"]


def select(control, previous, ledger, output):
    base = read(previous)
    verified = read(ledger)
    if not digest(control)==base["parent_link_sha256"]==verified["inputs"]["control_sha256"] or checked_oracle()!=verified["inputs"]["oracle_sha256"]:
        raise ValueError("util-linux compiler control or canonical oracle changed")
    selected, replacements = base["archives"].copy(), {}
    for key,entry in verified["verified"].items():
        folder = ROOT/entry["directory"]
        row = read(folder/"pilot.json")
        if (key != row["archive"] or digest(folder/"pilot.json")!=entry["pilot_sha256"]
                or not row["candidate_sha256"]==digest(folder/Path(key).name)==entry["archive_sha256"]
                or any(entry[f]!=v for f,v in facts(row).items())):
            raise ValueError(f"wrong util-linux source or archive receipt for {key}")
        if selected.get(key,{}).get("pilot") != row.get("ffi_parent"):
            continue
        selected[key]=dict(directory=entry["directory"],pilot=row)
        replacements[key]=entry
    return save_recount(control,previous,output,base,selected,replacements,
                        dict(exclusive_oracle_sha256=checked_oracle(),batch_sha256=digest(ledger)))


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    sub=cli.add_subparsers(dest="mode",required=True)
    cold=sub.add_parser("batch")
    for k in ("control","selection","store","ledger"):
        cold.add_argument(k,type=Path)
    cold.add_argument("keys",nargs="+")
    enroll=sub.add_parser("select")
    for k in ("control","selection","ledger","output"):
        enroll.add_argument(k,type=Path)
    a=cli.parse_args()
    if a.mode=="batch":
        raise SystemExit(0 if batch(a.control,a.selection,a.store,a.ledger,a.keys) else 1)
    result=select(a.control,a.selection,a.ledger,a.output)
    print(result["counts"]["all"]["after"] if result else "no compatible new util-linux archives")
