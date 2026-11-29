#!/usr/bin/env python3
"""Cold-build checked socket layouts with preceding leaf/CMSG edits and recount selected archives."""
# SPDX-License-Identifier: 0BSD
import argparse
import fcntl
from hashlib import sha256
from pathlib import Path

from bounded_cmsg_next import checked_oracle
from build_ffi_cohort import BOUNDED_CMSG, LEAF_LAYOUTS, SOCKET_LAYOUTS, UNUSED_LAYOUTS, NoReduction, build
from share_socket_message_layouts import PINS
from verify_unused_type_rebase import ROOT, digest, read, write_result

REFERENCE = ROOT / "evidence/socket-message-layout-abi.json"
PASSES = [LEAF_LAYOUTS, BOUNDED_CMSG, SOCKET_LAYOUTS, UNUSED_LAYOUTS]


def abi_witness():
    proof = read(REFERENCE)
    path = ROOT / "tests/socket-message-layouts"
    compilers = {r+"/"+c for r in ("1.99.0","nightly-2023-04-15") for c in ("gcc","clang-18")}
    if (proof["declaration_sha256"] != PINS or set(proof["compilers"]) != compilers
            or any(v != dict(datagrams=561, layout_properties=13, memcheck=True) for v in proof["compilers"].values())
            or proof["probe_sha256"] != digest(path/"probe.rs") or proof["driver_sha256"] != digest(path/"compare.c")):
        raise ValueError("incomplete native Linux socket layout checks")
    return digest(REFERENCE)


def checked_layout(stage):
    witness = abi_witness()
    groups = stage["groups"]
    if (stage["declaration_sha256"] != PINS or stage["raw_pointer_types_removed"] != sum(g["pointer_types_removed"] for g in groups)
            or any(len(g["modules"]) < 2 or len(g["modules"]) != len(set(g["modules"]))
                   or g["header_provider"] not in g["modules"]
                   or not 3*(len(g["modules"])-1) <= g["pointer_types_removed"] <= 4*len(g["modules"])-3
                   for g in groups)):
        raise ValueError("socket type groups differ from the checked native layouts")
    return dict(canonical_reference=REFERENCE.name, report_sha256=witness)


def contains_parent(row, previous):
    while row is not None:
        if row == previous:
            return True
        row = row.get("ffi_parent") or row.get("closed_inline_parent")
    return previous is None


def check(directory):
    row = read(directory / "pilot.json")
    order = row["ffi_order"]
    facts = row["ffi_passes"][SOCKET_LAYOUTS]["facts"]
    checked_layout(facts)
    if not facts["groups"] and row["ffi_passes"][SOCKET_LAYOUTS]["before"] != row["ffi_passes"][SOCKET_LAYOUTS]["after"]:
        raise ValueError("empty socket layout pass changed the compiler inputs")
    if (SOCKET_LAYOUTS not in order or order != [n for n in PASSES if n in order]
            or facts["declaration_sha256"] != PINS or facts["raw_pointer_types_removed"] < 0
            or facts["raw_pointer_types_removed"] != sum(g["pointer_types_removed"] for g in facts["groups"])
            or digest(directory / Path(row["archive"]).name) != row["candidate_sha256"]):
        raise ValueError("unexpected socket layout archive or compiler recipe")
    if BOUNDED_CMSG in order:
        stage = row["ffi_passes"][BOUNDED_CMSG]
        if stage["facts"]["modules"]:
            checked_oracle(stage["facts"])
        elif stage["before"] != stage["after"] or stage["facts"]["raw_pointer_types_removed"] != 0:
            raise ValueError("empty ancillary-message pass changed a compiler source")
    return row


def select(control, previous, directories, output):
    from qualify_ffi_cohort import namespace_available
    from select_ffi_literal_batch import save_recount

    oracle = abi_witness()
    current = read(previous)
    if current["parent_link_sha256"] != digest(control):
        raise ValueError("previous source census belongs to another control")
    archives = current["archives"].copy()
    replaced, seen = {}, set()
    for directory in directories:
        row = check(directory)
        key = row["archive"]
        if key in seen:
            raise ValueError(f"duplicate archive {key}")
        seen.add(key)
        old = archives.get(key,{}).get("pilot")
        if not contains_parent(row.get("ffi_parent"),old) or not namespace_available(key,row):
            continue
        gain = row["raw_pointer_types_removed"] - (old or {}).get("raw_pointer_types_removed",0)
        if gain <= 0:
            continue
        archives[key] = dict(directory=str(directory.resolve().relative_to(ROOT)),pilot=row)
        replaced[key] = dict(gain=gain, passes={n:row["ffi_passes"][n]["facts"]["raw_pointer_types_removed"] for n in row["ffi_order"]},
                             candidate_sha256=row["candidate_sha256"], pilot_sha256=digest(directory/"pilot.json"))
    return save_recount(control,previous,output,current,archives,replaced,dict(socket_layout_abi_sha256=oracle))


def batch(control, selection, output, keys):
    from qualify_ffi_cohort import remaining_passes

    manifest = read(selection)
    release = read(control)
    if manifest["parent_link_sha256"] != digest(control) or len(set(keys)) != len(keys):
        raise ValueError("invalid socket layout batch or repeated archive")
    output.mkdir(exist_ok=True, parents=True)
    with (output / "build.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        inputs = dict(control_sha256=digest(control), selection_sha256=digest(selection), abi_sha256=abi_witness(), archives=keys)
        result_path = output / "results.json"
        results = read(result_path) if result_path.exists() else dict(inputs=inputs, verified={}, unchanged={}, failures={})
        if results["inputs"] != inputs:
            raise ValueError("saved socket batch belongs to other compiler inputs")
        results.setdefault("unchanged", {})
        for key in keys:
            if key not in release["source_library_sha256"] or Path(key).parts[2] == "iproute2-7.3.0":
                raise ValueError(f"unsupported archive in generic socket batch: {key}")
            parent = manifest["archives"].get(key,{}).get("pilot")
            dest = output / (Path(key).stem+"-"+sha256(key.encode()).hexdigest()[:12])
            order = remaining_passes(parent,PASSES)
            try:
                if SOCKET_LAYOUTS not in order:
                    raise ValueError("socket layouts already applied")
                if not dest.exists():
                    build(control,key,parent,order,dest)
                row = check(dest)
                if row.get("ffi_parent") != parent or row["ffi_order"] != order or row["archive"] != key:
                    raise ValueError("saved archive has different compiler inputs")
                results["verified"][key] = dict(directory=str(dest.resolve().relative_to(ROOT)), candidate_sha256=row["candidate_sha256"],
                                                pilot_sha256=digest(dest/"pilot.json"))
                results["failures"].pop(key,None)
                results["unchanged"].pop(key,None)
            except NoReduction:
                results["unchanged"][key] = (parent or {}).get("candidate_sources_sha256")
                results["verified"].pop(key,None)
                results["failures"].pop(key,None)
            except Exception as err:
                results["unchanged"].pop(key,None)
                results["verified"].pop(key,None)
                results["failures"][key] = str(err)
            write_result(result_path,results)
        return results


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    parsers=p.add_subparsers(dest="operation",required=True)
    b=parsers.add_parser("build")
    for field in ("control","parent","output"):
        b.add_argument(field,type=Path)
    group=parsers.add_parser("batch")
    for field in ("control","selection","output"):
        group.add_argument(field,type=Path)
    group.add_argument("archives",nargs="+")
    s=parsers.add_parser("select")
    for field in ("control","previous","output"):
        s.add_argument(field,type=Path)
    s.add_argument("directories",type=Path,nargs="+")
    a=p.parse_args()
    if a.operation == "build":
        from qualify_ffi_cohort import remaining_passes

        abi_witness()
        parent=read(a.parent)
        order=remaining_passes(parent,PASSES)
        if SOCKET_LAYOUTS not in order:
            p.error("selected parent already includes socket layouts")
        build(a.control,parent["archive"],parent,order,a.output)
        check(a.output)
    elif a.operation == "batch":
        if batch(a.control,a.selection,a.output,a.archives)["failures"]:
            raise SystemExit("some socket layout archives need a retry")
    else:
        select(a.control,a.previous,a.directories,a.output)
