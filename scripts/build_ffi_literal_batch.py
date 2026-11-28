#!/usr/bin/env python3
"""Cold-build remaining C strings and eligible declaration passes on one pinned selection."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import fcntl
from hashlib import sha256
from pathlib import Path

from build_ffi_cohort import build, literal_pass, ranked_inputs
from qualify_ffi_cohort import remaining_passes
from verify_unused_type_rebase import ROOT, digest, read, write_result


def run(control, selection, ranking, ffi_rankings, output, reuse, jobs):
    release, current, ranks = read(control), read(selection), read(ranking)
    if (jobs < 1 or current["parent_link_sha256"] != digest(control)
            or ranks["compiler_selection_sha256"] != digest(selection)
            or ranks["link_report_sha256"] != digest(control)
            or ranks["selected_raw_pointer_types"] != current["counts"]["all"]["after"]
            or ranks["syntax_source_sha256"] != digest(ROOT / "tools/private-inlines/src/bin/c-string-literals.rs")
            or ranks["compiler_input_conversions"] != sum(ranks["archives"].values())):
        raise ValueError("incompatible literal ranking, compiler control or selection")
    ffi = ranked_inputs(control, ffi_rankings) if ffi_rankings else {}
    inputs = dict(control_sha256=digest(control), selection_sha256=digest(selection), literal_ranking_sha256=digest(ranking),
                  declaration_rankings_sha256=[digest(p) for p in ffi_rankings])
    by_key = defaultdict(list)
    for root in reuse:
        for path in sorted(root.glob("*/pilot.json")):
            row = read(path)
            if row["archive"] in ranks["archives"]:
                by_key[row["archive"]].append(path.parent)
    archives = output / "archives"
    archives.mkdir(parents=True, exist_ok=True)

    def one(key):
        parent = current["archives"].get(key, {}).get("pilot")
        if parent and "group_helper_sha256" in parent:
            raise ValueError("owned route tables require the per-engine archive tests")
        mode = literal_pass(release, key)
        order = [*remaining_passes(parent, ffi.get(key, {})), mode]
        folder = archives / (Path(key).stem + "-" + sha256(key.encode()).hexdigest()[:12])
        if not folder.exists():
            build(control, key, parent, order, folder, reuse=by_key[key])
        row = read(folder / "pilot.json")
        facts = row["ffi_passes"][mode]["facts"]
        if (row["archive"] != key or row.get("ffi_parent") != parent or row["ffi_order"] != order
                or row["control_sha256"] != release["source_library_sha256"][key]
                or row["candidate_sha256"] != digest(folder / Path(key).name)
                or facts["c_string_literals"] != facts["raw_ffi_pointer_extractions"]
                or facts["raw_pointer_types_removed"] != 2 * facts["c_string_literals"]
                or not 0 < facts["c_string_literals"] <= ranks["archives"][key]):
            raise ValueError(f"invalid combined literal archive for {key}")
        gains = {n:row["ffi_passes"][n]["facts"]["raw_pointer_types_removed"] for n in order}
        total = row["raw_pointer_types_removed"] - (parent["raw_pointer_types_removed"] if parent else 0)
        if total != sum(gains.values()):
            raise ValueError(f"source and per-pass counts disagree for {key}")
        return dict(directory=str(folder.resolve().relative_to(ROOT)), pilot_sha256=digest(folder / "pilot.json"),
                    candidate_sha256=row["candidate_sha256"], additional_pointer_types=total, passes=gains)

    path = output / "results.json"
    with (output / "build.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        results = read(path) if path.exists() else dict(inputs=inputs, verified={}, failures={})
        if results["inputs"] != inputs:
            raise ValueError("saved literal batch belongs to different compiler inputs")
        # Inspect previously qualified inputs again on resume. Existing archives skip compilation.
        # Small cached controls can establish the whole path before larger compiles finish.
        keys = sorted(ranks["archives"], key=lambda k: (not any(
            read(p / "pilot.json").get("c_string_literals") == ranks["archives"][k] and k not in current["archives"]
            for p in by_key[k]), -ranks["archives"][k], k))
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            tasks = {pool.submit(one, key): key for key in keys}
            for future in as_completed(tasks):
                key = tasks[future]
                try:
                    item = future.result()
                    old = results["verified"].get(key)
                    if old is not None and item != old:
                        raise ValueError("saved archive qualification changed")
                    results["verified"][key] = item
                    results["failures"].pop(key, None)
                except Exception as exc:
                    results["verified"].pop(key, None)
                    results["failures"][key] = str(exc)
                write_result(path, results)
                print(Path(key).name, results["failures"].get(key, results["verified"].get(key, {}).get("additional_pointer_types")), flush=True)
    return results


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "selection", "ranking", "output"):
        cli.add_argument(arg, type=Path)
    cli.add_argument("--declaration-ranking", type=Path, action="append", default=[])
    cli.add_argument("--reuse", type=Path, action="append", default=[])
    cli.add_argument("--jobs", type=int, default=1)
    args = cli.parse_args()
    results = run(args.control, args.selection, args.ranking, args.declaration_ranking, args.output, args.reuse, args.jobs)
    if results["failures"]:
        raise SystemExit("some archives need a retry; verified results are retained")
