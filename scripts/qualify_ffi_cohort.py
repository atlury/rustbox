#!/usr/bin/env python3
"""Build FFI reductions in archive cohorts, resume verified members and qualify the combined Linux ELF."""
# SPDX-License-Identifier: 0BSD
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import fcntl
from hashlib import sha256
from pathlib import Path
import subprocess

from build_ffi_cohort import NoReduction, build, ranked_inputs, read
from check_cargo_private_inlines import ROOT, digest
from qualify_package_rebuilds import qualify
from qualify_unused_type_batch import PACKAGES, e2fs_engine, routing_engine
from qualify_iproute2_combined_names import write_result


def namespace_available(key, row):
    return Path(key).parts[2] in PACKAGES or e2fs_engine(key, row) or routing_engine(key, row)


def build_cohorts(control, previous, rankings, output, roots, jobs, size, retry):
    if jobs < 1 or size < 1:
        raise ValueError("jobs and batch size must be positive")
    base = read(previous)
    if base["parent_link_sha256"] != digest(control):
        raise ValueError("base selection belongs to a different compiler control")
    control_archives = read(control)["source_library_sha256"]
    ranked = ranked_inputs(control, rankings)
    def priority(key):
        package = Path(key).parts[2]
        supported = package in PACKAGES or package in {"e2fsprogs-1.47.4","iproute2-7.3.0"}
        counts = ranked[key]
        return (not supported, len(counts) < 2, -sum(counts.values()), key)
    keys = sorted(ranked, key=priority)
    output.mkdir(parents=True, exist_ok=True)
    groups = [keys[i:i+size] for i in range(0,len(keys),size)]
    schedule = dict(control_sha256=digest(control), previous_selection_sha256=digest(previous),
                    rankings_sha256=[digest(path) for path in rankings], cohorts=groups)
    schedule_path = output / "schedule.json"
    if schedule_path.exists() and read(schedule_path) != schedule:
        raise ValueError("this build directory already has a different schedule")
    write_result(schedule_path, schedule)
    stores = output / "archives"
    stores.mkdir(exist_ok=True)

    def one(key):
        parent = base["archives"].get(key, {}).get("pilot")
        order = list(ranked[key])
        name = Path(key).stem + "-" + sha256(key.encode()).hexdigest()[:12]
        dest = stores / name
        with (stores / (name + ".lock")).open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not dest.exists():
                candidates = [p.parent for root in roots for p in sorted(root.glob("*/pilot.json"))
                              if read(p)["archive"] == key]
                try:
                    build(control, key, parent, order, dest, reuse=candidates)
                except NoReduction as error:
                    return "unchanged", str(error)
            row = read(dest / "pilot.json")
            if (row["archive"] != key or row.get("ffi_parent") != parent or row["ffi_order"] != order
                    or row["control_sha256"] != control_archives[key]
                    or row["candidate_sha256"] != digest(dest / Path(key).name)):
                raise ValueError("saved combined archive differs from the pinned inputs")
            totals = {k:row["ffi_passes"][k]["facts"]["raw_pointer_types_removed"] for k in order}
            gain = row["raw_pointer_types_removed"] - (parent["raw_pointer_types_removed"] if parent else 0)
            if gain != sum(totals.values()) or gain <= 0:
                raise ValueError("combined archive gain differs from the pass receipts")
            return "verified", dict(directory=dest.resolve().relative_to(ROOT).as_posix(), gain=gain, passes=totals,
                                    candidate_sha256=row["candidate_sha256"], pilot_sha256=digest(dest / "pilot.json"))

    for number, group in enumerate(groups, start=1):
        receipt = output / f"cohort-{number}.json"
        with receipt.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            rows = read(receipt) if receipt.exists() else dict(schedule_sha256=digest(schedule_path), verified={}, unchanged={}, failures={})
            if rows["schedule_sha256"] != digest(schedule_path):
                raise ValueError("saved receipts belong to a different schedule")
            for key, item in rows["verified"].items():
                folder = ROOT / item["directory"]
                if digest(folder / "pilot.json") != item["pilot_sha256"] or digest(folder / Path(key).name) != item["candidate_sha256"]:
                    raise ValueError(f"previously verified archive changed for {key}")
            pending = [k for k in group if k not in rows["verified"] and k not in rows["unchanged"] and (retry or k not in rows["failures"])]
            with ThreadPoolExecutor(max_workers=jobs) as workers:
                tasks = {workers.submit(one,k):k for k in pending}
                for task in as_completed(tasks):
                    key = tasks[task]
                    try:
                        category, item = task.result()
                        rows[category][key] = item
                        rows["failures"].pop(key, None)
                    except (ValueError, OSError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
                        rows["failures"][key] = str(error)
                    write_result(receipt, rows)
            write_result(receipt, rows)


def link_cohort(control, original, link_log, directory, through, output, volume):
    base = read(original)
    schedule = read(directory / "schedule.json")
    if (schedule["previous_selection_sha256"] != digest(original) or schedule["control_sha256"] != digest(control)
            or not 1 <= through <= len(schedule["cohorts"])):
        raise ValueError("unexpected schedule or cohort number")
    identical, changed, deferred = [], [], {}
    for n, keys in enumerate(schedule["cohorts"][:through],start=1):
        batch = read(directory / f"cohort-{n}.json")
        if (batch["schedule_sha256"] != digest(directory / "schedule.json")
                or set(keys) != set(batch["verified"]) | set(batch["failures"]) | set(batch["unchanged"])):
            raise ValueError(f"cohort {n} is still building")
        deferred.update(batch["failures"])
        for key, item in batch["verified"].items():
            folder = ROOT / item["directory"]
            row = read(folder / "pilot.json")
            if digest(folder / "pilot.json") != item["pilot_sha256"] or row.get("ffi_parent") != base["archives"].get(key,{}).get("pilot"):
                raise ValueError(f"unexpected compiler receipt for {key}")
            if row["candidate_sha256"] == row["control_sha256"]:
                identical.append(folder)
            elif namespace_available(key,row):
                changed.append(folder)
            else:
                deferred[key] = "requires a package link adapter and canonical command suite"
    if not changed and not identical:
        raise ValueError("no qualified archives for this cohort")
    qualify(control, original, link_log, output, changed, volume, extra_identical=identical)
    write_result(output / "cohorts.json", dict(through=through, schedule_sha256=digest(directory/"schedule.json"),
                 verified_sha256=digest(output/"verified.json"), deferred=deferred))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="mode",required=True)
    b = sub.add_parser("build")
    l = sub.add_parser("link")
    for p in (b,l):
        for name in ("control","previous","directory"):
            p.add_argument(name,type=Path)
    b.add_argument("--ranking", type=Path, action="append", required=True)
    b.add_argument("--reuse", type=Path, action="append", default=[])
    b.add_argument("--jobs", type=int, default=2)
    b.add_argument("--size", type=int, default=12)
    b.add_argument("--retry-failed",action="store_true")
    l.add_argument("link_log",type=Path)
    l.add_argument("through",type=int)
    l.add_argument("output",type=Path)
    l.add_argument("--coreutils-volume",default="rustbox-dsfield-c0e71f2883d5f8a4")
    a=cli.parse_args()
    if a.mode=="build":
        build_cohorts(a.control,a.previous,a.ranking,a.directory,a.reuse,a.jobs,a.size,a.retry_failed)
    else:
        with a.output.with_name(a.output.name+".lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            link_cohort(a.control,a.previous,a.link_log,a.directory,a.through,a.output,a.coreutils_volume)
