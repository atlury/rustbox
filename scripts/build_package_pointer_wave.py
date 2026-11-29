#!/usr/bin/env python3
"""Cold-build the outstanding bounded command-line implementations in one complete applet wave."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import fcntl
from pathlib import Path

from build_ffi_cohort import ASCII_CASE, CTYPE_VALUES, EXCLUSIVE_OPTIONS, LONGOPT, OPTION_BOUNDS, NoReduction, build
from package_pointer_batches import compiler_keys, package_groups
from qualify_ffi_cohort import remaining_passes
from recount_identical_ffi import traversal_facts
from verify_unused_type_rebase import ROOT, digest, read, write_result

CORE_RANK = ROOT / "evidence/coreutils-option-bounds-ranked-600571.json"
UTIL_RANK = ROOT / "evidence/util-linux-exclusive-options-ranked.json"
UTIL_CASE_RANK = ROOT / "evidence/util-linux-ascii-case-ranked.json"
UTIL_LONGOPT_RANK = ROOT / "evidence/util-linux-longopt-source.json"


def wave_plan(control, source, queue, index, *, include_ascii=True, include_longopt=True, include_ctype=True):
    groups = read(queue)
    if groups != package_groups() or not 1 <= index <= len(groups):
        raise ValueError("unknown package wave or stale public manifest")
    selected, release = read(source), read(control)
    if (selected["parent_link_sha256"] != digest(control)
            or selected["parent_binary_sha256"] != release["binary"]["sha256"]):
        raise ValueError("package inputs belong to a different compiler release")
    group = groups[index - 1]
    coreutils = group["package"] == "coreutils-9.12"
    if not coreutils and group["package"] != "util-linux-2.42.4":
        raise ValueError("no verified bounded option implementation for package")
    ranking = CORE_RANK if coreutils else UTIL_RANK
    target = OPTION_BOUNDS if coreutils else EXCLUSIVE_OPTIONS
    ranked = read(ranking)["archives"]
    states = {}
    ascii_rank = read(UTIL_CASE_RANK) if include_ascii and not coreutils else None
    if ascii_rank and ascii_rank["control_sha256"] != digest(control):
        raise ValueError("util-linux byte-comparison ranking belongs to a different control")
    longopt_rank = read(UTIL_LONGOPT_RANK) if include_longopt and not coreutils else None
    if longopt_rank and longopt_rank["control_sha256"] != digest(control):
        raise ValueError("util-linux option-name ranking belongs to a different control")
    from qualify_glibc_ctype_values import RANK as ctype_file
    ctype_rank = read(ctype_file) if include_ctype else None
    if ctype_rank and ctype_rank["control_sha256"] != digest(control):
        raise ValueError("character table ranking belongs to a different control")
    pending_passes = {}
    for key in compiler_keys(control, group):
        parent = selected["archives"].get(key, {}).get("pilot")
        if parent and (parent["archive"] != key or parent["control_sha256"] != release["source_library_sha256"][key]):
            raise ValueError(f"wave archive belongs to a different compiler release: {key}")
        eligible = [target] if key in ranked else []
        if ascii_rank and key in ascii_rank["archives"]:
            reference = ascii_rank["archives"][key]
            # Earlier pointer work can remove an entire private comparator.
            # Recheck the compiler source if the package wave has a newer parent.
            if (remaining_passes(parent, [ASCII_CASE]) and parent is not None
                    and parent["candidate_sources_sha256"] != reference["before"]):
                try:
                    build(control, key, parent, [ASCII_CASE])
                except NoReduction:
                    reference = None
            if reference:
                eligible.append(ASCII_CASE)
        if longopt_rank and key in longopt_rank["archives"]:
            possible = remaining_passes(parent, [*eligible, LONGOPT])
            if LONGOPT not in possible:
                eligible.append(LONGOPT)
            else:
                try:
                    projected = build(control, key, parent, possible)
                except NoReduction:
                    projected = None
                if projected and projected["ffi_passes"][LONGOPT]["facts"]["modules"]:
                    eligible.append(LONGOPT)
        if ctype_rank and key in ctype_rank["archives"]:
            eligible.append(CTYPE_VALUES)
        pending = remaining_passes(parent, eligible)
        if pending:
            states[key] = "pending"
            pending_passes[key] = pending
        elif eligible:
            recorded = traversal_facts(parent)
            if (any(recorded.get(t, {}).get("raw_pointer_types_removed", 0) <= 0 for t in eligible if t != CTYPE_VALUES)
                    or (CTYPE_VALUES in eligible and recorded.get(CTYPE_VALUES) != ctype_rank["archives"][key]["facts"])):
                raise ValueError(f"ranked archive recorded an empty bounded implementation: {key}")
            states[key] = "applied"
        else:
            states[key] = "outside-ranking"
    plan = dict(wave=index, package=group["package"], public_names=group["public_names"],
                control_sha256=digest(control), source_sha256=digest(source), queue_sha256=digest(queue),
                ranking_sha256=digest(ranking), target=target, archives=states)
    if ascii_rank:
        plan.update(ascii_ranking_sha256=digest(UTIL_CASE_RANK), pending_passes=pending_passes)
    if longopt_rank:
        plan.update(longopt_ranking_sha256=digest(UTIL_LONGOPT_RANK), pending_passes=pending_passes)
    if ctype_rank:
        plan.update(ctype_ranking_sha256=digest(ctype_file), pending_passes=pending_passes)
    return plan


def build_wave(control, source, queue, index, output):
    from qualify_coreutils_help_nodes import batch as coreutils_batch, select as coreutils_select
    from qualify_util_linux_exclusive import batch as util_linux_batch, select as util_linux_select
    output.mkdir(parents=True, exist_ok=True)
    with (output / "build.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        plan_path = output / "plan.json"
        existing = read(plan_path) if plan_path.exists() else None
        plan = wave_plan(control, source, queue, index, include_ascii=existing is None or "ascii_ranking_sha256" in existing,
                         include_longopt=existing is None or "longopt_ranking_sha256" in existing,
                         include_ctype=existing is None or "ctype_ranking_sha256" in existing)
        if plan_path.exists() and read(plan_path) != plan:
            raise ValueError("build directory belongs to another wave or compiler selection")
        write_result(plan_path, plan)
        keys = [key for key, status in plan["archives"].items() if status == "pending"]
        if not keys:
            return source
        work = ROOT / "work/analysis"
        ledger = output / "archives.json"
        if plan["target"] == OPTION_BOUNDS:
            ctype_keys = [k for k, stages in plan.get("pending_passes", {}).items() if CTYPE_VALUES in stages]
            ok = coreutils_batch(control, source, keys, work / "coreutils-option-bounds/cold", ledger,
                                option_bounds=True, ctype_keys=ctype_keys)
            select = coreutils_select
        else:
            ok = util_linux_batch(control, source, work / "util-linux-exclusive/cold", ledger, keys,
                                  targets=plan.get("pending_passes"))
            select = util_linux_select
        builds = read(ledger)
        if not ok or builds["failures"] or set(builds["verified"]) != set(keys):
            raise ValueError(f"incomplete package builds in {ledger}")
        if digest(source) != plan["source_sha256"]:
            raise ValueError("package source selection changed during the build")
        out = output / "selected"
        if not out.exists():
            select(control, source, ledger, out)
        selection, receipt = out / "selection.json", read(out / "source.json")
        if (set(receipt["replacements"]) != set(keys) or receipt["previous_selection_sha256"] != digest(source)
                or receipt["selection_sha256"] != digest(selection)):
            raise ValueError("package selection does not account for every pending archive")
        for key, result in builds["verified"].items():
            if receipt["replacements"][key]["pilot_sha256"] != result["pilot_sha256"]:
                raise ValueError(f"package archive changed after selection: {key}")
        return selection


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "source", "queue", "output"):
        cli.add_argument(arg, type=Path)
    cli.add_argument("--wave", type=int, required=True)
    args = cli.parse_args()
    print(build_wave(args.control, args.source, args.queue, args.wave, args.output))
