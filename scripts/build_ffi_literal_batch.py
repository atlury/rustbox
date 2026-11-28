#!/usr/bin/env python3
"""Cold-build ranked C strings or shared stdio layouts after eligible declaration passes."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import fcntl
from hashlib import sha256
from pathlib import Path

from build_ffi_cohort import BOUNDED_CMSG, LEAF_LAYOUTS, STDIO_LAYOUT, build, literal_pass, ranked_inputs
from qualify_ffi_cohort import remaining_passes
from verify_unused_type_rebase import ROOT, digest, read, write_result


def run(control, selection, ranking, ffi_rankings, output, reuse, jobs, *, stdio=False, leaf=False,
        defer_literals=None, exclude_packages=(), only_archives=(), also_share_leaves=False, also_bound_cmsg=False):
    release, current, ranks = read(control), read(selection), read(ranking)
    if (jobs < 1 or current["parent_link_sha256"] != digest(control)
            or ranks["compiler_selection_sha256"] != digest(selection)
            or ranks["link_report_sha256"] != digest(control)
            or ranks["selected_raw_pointer_types"] != current["counts"]["all"]["after"]):
        raise ValueError("incompatible ranking, compiler control or selection")
    ffi = ranked_inputs(control, ffi_rankings) if ffi_rankings else {}
    inputs = dict(control_sha256=digest(control), selection_sha256=digest(selection),
                  declaration_rankings_sha256=[digest(p) for p in ffi_rankings])
    if leaf and stdio:
        raise ValueError("select one final layout pass per ranking")
    if also_share_leaves:
        if leaf:
            raise ValueError("leaf layouts are already the ranked pass")
        inputs["followup_leaf_syntax_sha256"] = digest(ROOT / "tools/private-inlines/src/bin/leaf-layouts.rs")
    if also_bound_cmsg:
        from bounded_cmsg_next import HELPER
        inputs["followup_cmsg_sha256"] = digest(HELPER)
    if leaf:
        counts = {key: row["repeated_pointer_fields"] for key, row in ranks["archives"].items()}
        if (ranks["repeated_pointer_fields"] != sum(counts.values())
                or ranks["layout_source_sha256"] != digest(ROOT / "scripts/rank_leaf_c_layouts.py")
                or ranks["syntax_source_sha256"] != digest(ROOT / "tools/private-inlines/src/bin/leaf-layouts.rs")):
            raise ValueError("invalid C leaf layout ranking")
        inputs["leaf_ranking_sha256"] = digest(ranking)
    elif stdio:
        counts = {row["archive"]: row["repeated_pointer_fields"] for row in ranks["archives"]}
        if (len(counts) != len(ranks["archives"]) or ranks["repeated_pointer_fields"] != sum(counts.values())
                or ranks["layout_source_sha256"] != digest(ROOT / "scripts/share_stdio_layout.py")):
            raise ValueError("invalid shared stdio layout ranking")
        inputs["stdio_ranking_sha256"] = digest(ranking)
    else:
        counts = ranks["archives"]
        if (ranks["syntax_source_sha256"] != digest(ROOT / "tools/private-inlines/src/bin/c-string-literals.rs")
                or ranks["compiler_input_conversions"] != sum(counts.values())):
            raise ValueError("invalid literal ranking")
        inputs["literal_ranking_sha256"] = digest(ranking)
    if defer_literals:
        other = read(defer_literals)
        if not stdio or other["link_report_sha256"] != digest(control):
            raise ValueError("expected a literal batch on the same compiler control")
        counts = {k: count for k, count in counts.items() if k not in other["archives"]}
        inputs["deferred_literal_ranking_sha256"] = digest(defer_literals)
    if exclude_packages:
        counts = {k: count for k, count in counts.items() if Path(k).parts[2] not in exclude_packages}
        inputs["excluded_packages"] = sorted(set(exclude_packages))
    if only_archives:
        if set(only_archives) - counts.keys():
            raise ValueError("requested archive is outside the selected ranking")
        counts = {k: counts[k] for k in sorted(set(only_archives))}
        inputs["selected_archives"] = sorted(counts)
    if not counts:
        raise ValueError("no ranked archives selected")
    by_key = defaultdict(list)
    for root in reuse:
        for path in sorted(root.glob("*/pilot.json")):
            row = read(path)
            if row["archive"] in counts:
                by_key[row["archive"]].append(path.parent)
    archives = output / "archives"
    archives.mkdir(parents=True, exist_ok=True)

    def one(key):
        parent = current["archives"].get(key, {}).get("pilot")
        if parent and "group_helper_sha256" in parent:
            raise ValueError("owned route tables require the per-engine archive tests")
        mode = LEAF_LAYOUTS if leaf else STDIO_LAYOUT
        if not leaf and not stdio:
            mode = literal_pass(release, key)
        order = [*remaining_passes(parent, ffi.get(key, {})), mode]
        if also_share_leaves:
            order.append(LEAF_LAYOUTS)
        if also_bound_cmsg:
            order.append(BOUNDED_CMSG)
        folder = archives / (Path(key).stem + "-" + sha256(key.encode()).hexdigest()[:12])
        if not folder.exists():
            build(control, key, parent, order, folder, reuse=by_key[key])
        row = read(folder / "pilot.json")
        facts = row["ffi_passes"][mode]["facts"]
        if (row["archive"] != key or row.get("ffi_parent") != parent or row["ffi_order"] != order
                or row["control_sha256"] != release["source_library_sha256"][key]
                or row["candidate_sha256"] != digest(folder / Path(key).name)):
            raise ValueError(f"invalid combined archive for {key}")
        if leaf:
            from prepare_leaf_layouts import selection as layout_selection
            if (layout_selection(facts) != ranks["archives"][key]["layouts"]
                    or facts["raw_pointer_types_removed"] != counts[key]):
                raise ValueError(f"parsed layout owners differ from the compiler-source ranking for {key}")
        elif stdio:
            modules = facts["reexporting_modules"]
            if (not modules or len(set(modules)) != len(modules) or facts["provider"] in modules
                    or not 18 * len(modules) == facts["raw_pointer_types_removed"] <= counts[key]):
                raise ValueError(f"invalid shared FILE layout count for {key}")
        elif (facts["c_string_literals"] != facts["raw_ffi_pointer_extractions"]
                or facts["raw_pointer_types_removed"] != 2 * facts["c_string_literals"]
                or not 0 < facts["c_string_literals"] <= counts[key]):
            raise ValueError(f"invalid combined literal archive for {key}")
        if also_share_leaves:
            final = row["ffi_passes"][LEAF_LAYOUTS]
            leaves = final["facts"]
            removed = sum(spec["pointer_fields"] * len(spec["consumers"]) for spec in leaves["leaf_layouts"].values())
            if final["before"] != row["ffi_passes"][mode]["after"] or leaves["raw_pointer_types_removed"] != removed:
                raise ValueError(f"shared leaf layouts differ from the last compiler input for {key}")
        if also_bound_cmsg:
            stage = row["ffi_passes"][BOUNDED_CMSG]
            iterator = stage["facts"]
            if (stage["before"] != row["ffi_passes"][order[-2]]["after"]
                    or iterator["helper_sha256"] != inputs["followup_cmsg_sha256"]
                    or iterator["raw_pointer_types_removed"] != 6 * len(iterator["modules"])):
                raise ValueError(f"ancillary-message iterator differs from the selected sources for {key}")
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
        keys = sorted(counts, key=lambda k: (not any(
            read(p / "pilot.json").get("raw_pointer_types_removed" if stdio or leaf else "c_string_literals") == counts[k]
            and k not in current["archives"] for p in by_key[k]), -counts[k], k))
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
    cli.add_argument("--shared-stdio-layouts", action="store_true", help="use a selected-source FILE layout ranking")
    cli.add_argument("--shared-leaf-layouts", action="store_true", help="use a selected-source C leaf struct ranking")
    cli.add_argument("--only-archive", action="append", default=[], help="build this ranked archive; repeat for a group")
    cli.add_argument("--also-share-leaves", action="store_true", help="share remaining C leaf layouts in the same cold build")
    cli.add_argument("--also-bound-cmsg", action="store_true", help="use the bounded ancillary-message iterator in the same cold build")
    cli.add_argument("--defer-literals", type=Path, help="leave archives in this active literal ranking for a later combined build")
    cli.add_argument("--exclude-package", action="append", default=[])
    args = cli.parse_args()
    results = run(args.control, args.selection, args.ranking, args.declaration_ranking, args.output, args.reuse, args.jobs,
                  stdio=args.shared_stdio_layouts, leaf=args.shared_leaf_layouts, only_archives=args.only_archive,
                  defer_literals=args.defer_literals, exclude_packages=args.exclude_package,
                  also_share_leaves=args.also_share_leaves, also_bound_cmsg=args.also_bound_cmsg)
    if results["failures"]:
        raise SystemExit("some archives need a retry; verified results are retained")
