#!/usr/bin/env python3
"""Cold-build and enroll util-linux exclusive-option borrows with compatible compiler cleanups."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
import fcntl
from pathlib import Path
import subprocess

from build_ffi_cohort import ASCII_CASE, CTYPE_VALUES, DEAD_BLOCKS, EXCLUSIVE_OPTIONS, LONGOPT, UNUSED_LAYOUTS, build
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


def order(parent, targets=(EXCLUSIVE_OPTIONS,)):
    if not targets or list(targets) != [t for t in (EXCLUSIVE_OPTIONS, ASCII_CASE, LONGOPT, CTYPE_VALUES) if t in targets]:
        raise ValueError("unknown, repeated or unordered util-linux transformation")
    prefix = [t for t in targets if t != CTYPE_VALUES]
    return [*prefix, *remaining_passes(parent, [DEAD_BLOCKS]), *([CTYPE_VALUES] if CTYPE_VALUES in targets else []), UNUSED_LAYOUTS]


def facts(row, targets=(EXCLUSIVE_OPTIONS,)):
    parent = row.get("ffi_parent")
    if row["ffi_order"] != order(parent, targets) or Path(row["archive"]).parts[2] != "util-linux-2.42.4" or not batch_name(row["archive"]):
        raise ValueError("unexpected compiler recipe for util-linux exclusive options")
    before = (parent or {}).get("candidate_sources_sha256",row["parent_sources_sha256"])
    gains = {}
    for name in row["ffi_order"]:
        stage = row["ffi_passes"][name]
        if stage["before"] != before:
            raise ValueError("disconnected util-linux source transformations")
        before = stage["after"]
        gains[name] = stage["facts"]["raw_pointer_types_removed"]
    if (before != row["candidate_sources_sha256"] or
            sum(gains.values()) != row["raw_pointer_types_removed"]-(parent or {}).get("raw_pointer_types_removed", 0)):
        raise ValueError("util-linux source hashes or pointer gains disagree")
    modules = {}
    if EXCLUSIVE_OPTIONS in targets:
        opts = row["ffi_passes"][EXCLUSIVE_OPTIONS]["facts"]
        modules = opts["modules"]
        if (not modules or opts["canonical_sha256"] != CANONICAL or opts["helper_sha256"] != digest(HELPER)
                or gains[EXCLUSIVE_OPTIONS] != sum(4+2*r["calls"] for r in modules.values())
                or any(r["groups"]<1 or r["calls"]<1 or r["raw_pointer_types_removed"]!=4+2*r["calls"] for r in modules.values())):
            raise ValueError("util-linux exclusive-option group comparisons disagree")
    result = dict(gain=sum(gains.values()), passes=gains, modules=modules)
    if ASCII_CASE in targets:
        from test_util_linux_ascii_case import pins
        from util_linux_ascii_case import GENERATED
        case = row["ffi_passes"][ASCII_CASE]["facts"]
        evidence = pins()
        found = case["modules"]
        if (not found or any(case[k] != evidence[k] for k in ("abi_sha256", "header_sha256", "helper_sha256"))
                or case["generated_sha256"] != GENERATED or gains[ASCII_CASE] != sum(sum(m.values()) for m in found.values())
                or any(not m or not m.keys() <= GENERATED.keys() or set(m.values()) != {4} for m in found.values())):
            raise ValueError("util-linux case-comparison functions differ from verified inputs")
        result["case_modules"] = found
    if LONGOPT in targets:
        from test_util_linux_longopt import CANONICAL as longopt_source, HELPER as longopt_helper
        from util_linux_longopt import GENERATED as lookup_functions, canonical_tables
        stage = row["ffi_passes"][LONGOPT]["facts"]
        found = stage["modules"]
        if (not found or stage["canonical_sha256"] != longopt_source or stage["helper_sha256"] != digest(longopt_helper)
                or gains[LONGOPT] != sum(m["raw_pointer_types_removed"] for m in found.values())
                or any(m["generated_sha256"] not in lookup_functions or m["calls"] < 1 or not m["tables"]
                       or min(m["tables"].values()) < 1 or m["raw_pointer_types_removed"] != 6 + m["calls"]
                       or m.get("canonical_table") != canonical_tables(module, m["tables"])
                       for module, m in found.items())):
            raise ValueError("bounded option-name tables differ from their reviewed source")
        result["longopt_modules"] = found
    if CTYPE_VALUES in targets:
        from qualify_glibc_ctype_values import checked_stage
        result.update(checked_stage(row))
    return result


def batch(control, selection, store, ledger, keys, *, targets=None):
    oracle = checked_oracle()
    snapshot = read(selection)
    pins = dict(control_sha256=digest(control),selection_sha256=digest(selection),keys=sorted(keys),oracle_sha256=oracle)
    if targets is not None:
        from test_util_linux_ascii_case import check_oracle
        if set(targets) != set(keys):
            raise ValueError("expected a pass list for each util-linux archive")
        pins.update(targets=targets, ascii_oracle_sha256=check_oracle())
        if any(LONGOPT in stages for stages in targets.values()):
            from test_util_linux_longopt import checked_oracle as lookup_oracle
            pins["longopt_oracle_sha256"] = lookup_oracle()
    if snapshot["parent_link_sha256"] != digest(control) or not keys or len(set(keys))!=len(keys):
        raise ValueError("missing or conflicting util-linux archive inputs")
    result = read(ledger) if ledger.is_file() else dict(inputs=pins,verified={},failures={})
    if result["inputs"] != pins:
        raise ValueError("util-linux batch ledger belongs to a different compiler selection")
    store.mkdir(parents=True,exist_ok=True)
    for key in keys:
        try:
            parent = snapshot["archives"].get(key,{}).get("pilot")
            wanted = targets[key] if targets is not None else (EXCLUSIVE_OPTIONS,)
            passes = order(parent, wanted)
            expected = build(control,key,parent,passes)
            info = facts(expected, wanted)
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
    targets = verified["inputs"].get("targets")
    if targets is not None:
        from test_util_linux_ascii_case import check_oracle
        if verified["inputs"]["ascii_oracle_sha256"] != check_oracle() or set(targets) != set(verified["inputs"]["keys"]):
            raise ValueError("unexpected util-linux byte-comparison oracle or archive set")
        if any(LONGOPT in stages for stages in targets.values()):
            from test_util_linux_longopt import checked_oracle as lookup_oracle
            if verified["inputs"].get("longopt_oracle_sha256") != lookup_oracle():
                raise ValueError("util-linux option-name oracle changed after cold compilation")
    selected, replacements = base["archives"].copy(), {}
    for key,entry in verified["verified"].items():
        folder = ROOT/entry["directory"]
        row = read(folder/"pilot.json")
        if (key != row["archive"] or digest(folder/"pilot.json")!=entry["pilot_sha256"]
                or not row["candidate_sha256"]==digest(folder/Path(key).name)==entry["archive_sha256"]
                or any(entry[f]!=v for f,v in facts(row, targets[key] if targets is not None else (EXCLUSIVE_OPTIONS,)).items())):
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
