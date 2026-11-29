#!/usr/bin/env python3
"""Build FFI reductions in archive cohorts, resume verified members and qualify the combined Linux ELF."""
# SPDX-License-Identifier: 0BSD
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import fcntl
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import time

from build_ffi_cohort import NoReduction, build, ranked_inputs, read
from build_scalar_alias_chains import receipt_scanner
from check_cargo_private_inlines import ROOT, digest
from qualify_package_rebuilds import qualify
from grouped_inetutils_control import CONTROL_VOLUME
from grouped_small_batches import batch_name
from qualify_unused_type_batch import PACKAGES, e2fs_engine, routing_engine
from qualify_iproute2_combined_names import write_result


def namespace_available(key, row):
    return Path(key).parts[2] in PACKAGES or batch_name(key) or e2fs_engine(key, row) or routing_engine(key, row)


def remaining_passes(parent, ranked):
    applied = set()
    while parent:
        applied.update(parent.get("ffi_order", []))
        applied.update(parent.get("private_engine_passes", {}))
        applied.add(receipt_scanner(parent))
        parent = (parent.get("ffi_parent") or parent.get("closed_inline_parent") or parent.get("foreign_declaration_parent")
                  or parent.get("private_engine_exports", {}).get("compiler_parent"))
    return [name for name in ranked if name not in applied]


def build_cohorts(control, previous, rankings, output, roots, jobs, size, retry, *, rebase=None, cohorts=()):
    if jobs < 1 or size < 1:
        raise ValueError("jobs and batch size must be positive")
    base = read(previous)
    if base["parent_link_sha256"] != digest(control):
        raise ValueError("base selection belongs to a different compiler control")
    control_archives = read(control)["source_library_sha256"]
    ranked = ranked_inputs(control, rankings)
    def priority(key):
        package = Path(key).parts[2]
        supported = package in PACKAGES or batch_name(key) or package in {"e2fsprogs-1.47.4","iproute2-7.3.0"}
        counts = ranked[key]
        return (not supported, len(counts) < 2, -sum(counts.values()), key)
    keys = sorted(ranked, key=priority)
    output.mkdir(parents=True, exist_ok=True)
    groups = [keys[i:i+size] for i in range(0,len(keys),size)]
    schedule = dict(control_sha256=digest(control), previous_selection_sha256=digest(previous),
                    rankings_sha256=[digest(path) for path in rankings], cohorts=groups)
    schedule_path = output / "schedule.json"
    if schedule_path.exists():
        saved = read(schedule_path)
        groups = saved["cohorts"]
        members = [key for group in groups for key in group]
        if (dict(saved, cohorts=schedule["cohorts"]) != schedule or sorted(members) != sorted(keys)
                or any(len(group) != size for group in groups[:-1])
                or not groups or not 0 < len(groups[-1]) <= size):
            raise ValueError("saved batch has different inputs or batch size")
    else:
        write_result(schedule_path, schedule)
    if any(n < 1 or n > len(groups) for n in cohorts):
        raise ValueError("unknown archive cohort")
    selection = base
    proof = {}
    store_root = output
    if rebase:
        # Pin one fully replayed parent manifest for every receipt in this run.
        selection = compatible_selection(control, previous, rebase, allow_changed=True)
        from archive_selection_delta import encoded
        fingerprint = sha256(encoded(selection)).hexdigest()
        store_root = output / "rebased" / fingerprint
        store_root.mkdir(parents=True, exist_ok=True)
        pinned = store_root / "parent.json"
        if not pinned.exists():
            write_result(pinned, selection)
        if digest(pinned) != fingerprint:
            raise ValueError("saved rebase parent differs from its compiler source selection")
        proof = dict(build_parent_sha256=fingerprint)
    stores = store_root / "archives"
    stores.mkdir(exist_ok=True)

    def one(key):
        parent = selection["archives"].get(key, {}).get("pilot")
        order = remaining_passes(parent, ranked[key]) if rebase else list(ranked[key])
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
                                    candidate_sha256=row["candidate_sha256"], pilot_sha256=digest(dest / "pilot.json"), **proof)

    for number in dict.fromkeys(cohorts or range(1, len(groups) + 1)):
        group = groups[number - 1]
        if rebase:
            # Owned route tables have a separate archive and Memcheck qualification.
            group = [key for key in group
                     if selection["archives"].get(key) != base["archives"].get(key)
                     and "group_helper_sha256" not in selection["archives"][key]["pilot"]
                     and remaining_passes(selection["archives"][key]["pilot"], ranked[key])]
            if not group:
                continue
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
            attempts = store_root / f"attempts-{number}.json"
            attempts_done = read(attempts) if rebase and attempts.exists() else {}
            if rebase:
                pending = [key for key in pending if key not in attempts_done or (retry and "error" in attempts_done[key])]
            with ThreadPoolExecutor(max_workers=jobs) as workers:
                tasks = {workers.submit(one,k):k for k in pending}
                for task in as_completed(tasks):
                    key = tasks[task]
                    try:
                        category, item = task.result()
                        if not rebase or category == "verified":
                            rows[category][key] = item
                            rows["failures"].pop(key, None)
                        if rebase:
                            attempts_done[key] = {category: item}
                    except (ValueError, OSError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
                        if rebase:
                            attempts_done[key] = {"error": str(error)}
                        else:
                            rows["failures"][key] = str(error)
                    if rebase:
                        write_result(attempts, attempts_done)
                    write_result(receipt, rows)
            write_result(receipt, rows)


def compatible_selection(control, original, extra, *, allow_changed=False):
    from recount_identical_ffi import preserves_traversals
    base = read(original)
    if extra is None:
        return base
    selected = read(extra)
    release = read(control)
    if (selected["parent_link_sha256"] != base["parent_link_sha256"] or digest(control) != base["parent_link_sha256"]
            or selected["parent_binary_sha256"] != base["parent_binary_sha256"]
            or not base["archives"].keys() <= selected["archives"].keys()):
        raise ValueError("additional compiler selection has a different base")
    gains = 0
    for key, item in selected["archives"].items():
        parent = base["archives"].get(key)
        if parent == item:
            continue
        row = item["pilot"]
        expected = release["source_library_sha256"][key]
        old = parent["pilot"] if parent else {}
        gain = row["raw_pointer_types_removed"] - old.get("raw_pointer_types_removed", 0)
        different = row["candidate_sha256"] != old.get("candidate_sha256", expected)
        if (gain <= 0 or row["control_sha256"] != expected or (not different and not preserves_traversals(old, row))
                or (different and (not allow_changed or row["candidate_sha256"] == expected or not namespace_available(key, row)))
                or (parent and row["parent_sources_sha256"] != old["parent_sources_sha256"])
                or any(field in old and old[field] != row.get(field) for field in ("bounded_parser", "bounded_cmp", "group_helper_sha256"))):
            raise ValueError(f"extra compiler selection changes an unqualified archive or loses an accepted reduction for {key}")
        gains += gain
    if base["counts"]["all"]["after"] - gains != selected["counts"]["all"]["after"]:
        raise ValueError("extra compiler selection has a different aggregate reduction")
    return selected


def link_cohort(control, original, link_log, directory, through, output, volume, extra=None, *, allow_changed=False, linux_archive_cache=False):
    base = read(original)
    effective = compatible_selection(control, original, extra, allow_changed=allow_changed)
    schedule = read(directory / "schedule.json")
    if (schedule["previous_selection_sha256"] != digest(original) or schedule["control_sha256"] != digest(control)
            or not 1 <= through <= len(schedule["cohorts"])):
        raise ValueError("unexpected schedule or cohort number")
    identical, changed, deferred = [], [], {}
    parents = {}
    for n, keys in enumerate(schedule["cohorts"][:through],start=1):
        batch = read(directory / f"cohort-{n}.json")
        reported = [key for state in ("verified", "failures", "unchanged") for key in batch[state]]
        if (batch["schedule_sha256"] != digest(directory / "schedule.json")
                or sorted(keys) != sorted(reported)):
            raise ValueError(f"cohort {n} is still building")
        deferred.update(batch["failures"])
        for key, item in batch["verified"].items():
            folder = ROOT / item["directory"]
            row = read(folder / "pilot.json")
            parent = base
            if "build_parent_sha256" in item:
                fingerprint = item["build_parent_sha256"]
                if len(fingerprint) != 64 or any(c not in "0123456789abcdef" for c in fingerprint):
                    raise ValueError("invalid compiler selection checksum")
                if fingerprint not in parents:
                    path = directory / "rebased" / fingerprint / "parent.json"
                    if digest(path) != fingerprint:
                        raise ValueError("rebase parent checksum differs")
                    parents[fingerprint] = compatible_selection(control, original, path, allow_changed=True)
                parent = parents[fingerprint]
            if digest(folder / "pilot.json") != item["pilot_sha256"] or row.get("ffi_parent") != parent["archives"].get(key,{}).get("pilot"):
                raise ValueError(f"unexpected compiler receipt for {key}")
            previous_row = effective["archives"].get(key, {}).get("pilot", {})
            if row["raw_pointer_types_removed"] <= previous_row.get("raw_pointer_types_removed", 0):
                continue
            if any(field in previous_row and previous_row[field] != row.get(field) for field in ("bounded_parser", "bounded_cmp", "group_helper_sha256")):
                deferred[key] = "retain the selected algorithm pending a combined archive"
            elif row["candidate_sha256"] == row["control_sha256"]:
                if previous_row.get("candidate_sha256", row["control_sha256"]) == row["control_sha256"]:
                    identical.append(folder)
                else:
                    deferred[key] = "retain the selected changed archive pending a combined qualification"
            elif namespace_available(key,row):
                changed.append(folder)
            else:
                deferred[key] = "requires a package link adapter and canonical command suite"
    if not changed and not identical and extra is None:
        raise ValueError("no qualified archives for this cohort")
    qualify(control, extra or original, link_log, output, changed, volume, extra_identical=identical,
            linux_archive_cache=linux_archive_cache)
    write_result(output / "cohorts.json", dict(through=through, schedule_sha256=digest(directory/"schedule.json"),
                 verified_sha256=digest(output/"verified.json"), deferred=deferred))


def finished(directory, groups):
    ready = 0
    for i, keys in enumerate(groups, start=1):
        receipt = directory / f"cohort-{i}.json"
        if not receipt.is_file():
            break
        rows = read(receipt)
        reported = [key for status in ("verified", "unchanged", "failures") for key in rows[status]]
        if set(reported) - set(keys) or len(reported) != len(set(reported)):
            raise ValueError(f"inconsistent results in {receipt}")
        if len(reported) != len(keys):
            break
        ready = i
    return ready


def public_suites(output):
    elf = output / "linked/rustbox"
    public_binary_suites(output, elf, read(output / "verified.json")["commands"]["binary_sha256"])


def public_binary_suites(output, elf, binary):
    if digest(elf) != binary:
        raise ValueError("public tests require the canonically checked executable")
    reports = output / ("public-" + binary)
    reports.mkdir(exist_ok=True)
    mounted = Path("/work") / reports.resolve().relative_to(ROOT)
    target = "/rustbox-test-elf/rustbox"
    suites = [
        ("dispatch", 884, ["scripts/test_rustbox_multicall.sh", target, mounted/"dispatch.json"]),
        ("batch", 14022, ["scripts/run_multicall_tool.sh", "python3", "/work/scripts/test_rustbox_batch_differential.py",
            "--repository", "/work", "--coreutils-root", "/rustbox-coreutils", "--util-linux-build",
            "/rustbox-util-linux/canonical-clang-compdb", "--rustbox", target, "--report-directory", mounted/"cases",
            "--jobs", "4", "--reuse-passing", "--output", mounted/"batch.json"]),
    ]
    env = dict(os.environ, RUSTBOX_MULTICALL_TEST_BINARY=str(elf.resolve()))
    receipt = output / "public.json"
    if receipt.exists():
        saved = read(receipt)
        if (saved["binary_sha256"] != binary or set(saved["suites"]) != {name for name, _, _ in suites}
                or any(saved["suites"][name] != dict(passed=count, report_sha256=digest(reports / (name + ".json")))
                       for name, count, _ in suites)):
            raise ValueError("saved public checks differ from the executable or test reports")
        return
    results = {}
    for name, count, cmd in suites:
        with (reports / (name + ".log")).open("w") as log:
            subprocess.run(cmd, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
        path = reports / (name + ".json")
        data = read(path)
        if data["cases"] != count or data["passed"] != count or digest(elf) != binary:
            raise ValueError(f"incorrect public {name} total or executable")
        results[name] = dict(passed=count, report_sha256=digest(path))
    write_result(output/"public.json", dict(binary_sha256=binary, suites=results))


def follow(control, previous, directory, link_log, output, volume, interval, extra=None, *, allow_changed=False, linux_archive_cache=False):
    if interval <= 0:
        raise ValueError("poll interval must be positive")
    schedule = read(directory / "schedule.json")
    groups = schedule["cohorts"]
    output.mkdir(parents=True, exist_ok=True)
    last = None
    def hashes(count):
        return tuple(digest(directory / f"cohort-{i}.json") for i in range(1, count + 1))

    while True:
        ready = finished(directory, groups)
        receipts = hashes(ready)
        if ready == 0:
            time.sleep(interval)
            continue
        peer_bytes = extra.read_bytes() if extra else b""
        peer_hash = sha256(peer_bytes).hexdigest() if extra else ""
        identity = (receipts, peer_hash)
        if identity == last:
            time.sleep(interval)
            continue
        # Pin the peer bytes for this link. Later completed archives can enter
        # the next revision even if the number of finished cohorts stays fixed.
        revision = sha256(("".join(receipts) + peer_hash).encode()).hexdigest()[:12]
        result = output / f"through-{ready}-{revision}"
        with result.with_suffix(".follow.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            pinned = None
            if extra:
                pinned = output / ("peer-" + peer_hash + ".json")
                if not pinned.exists():
                    from tempfile import NamedTemporaryFile
                    with NamedTemporaryFile(dir=output, delete=False) as staged:
                        staged.write(peer_bytes)
                    Path(staged.name).replace(pinned)
                if digest(pinned) != peer_hash:
                    raise ValueError("saved peer selection differs from its digest")
            # A new process picks up package adapters registered during a long build.
            process = subprocess.run([sys.executable, "-B", __file__, "link", control, previous, directory, link_log,
                            str(ready), result, "--coreutils-volume", volume,
                            *(["--linux-archive-cache"] if linux_archive_cache else []),
                            *(["--candidate-selection" if allow_changed else "--unchanged-selection", pinned] if pinned else [])])
            if receipts != hashes(ready) or (extra and digest(extra) != peer_hash):
                continue
            process.check_returncode()
            if ready == len(groups):
                public_suites(result)
                if receipts == hashes(ready) and (not extra or digest(extra) == peer_hash):
                    return
        last = identity


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="mode",required=True)
    b = sub.add_parser("build")
    l = sub.add_parser("link")
    f = sub.add_parser("follow")
    for p in (b,l,f):
        for name in ("control","previous","directory"):
            p.add_argument(name,type=Path)
    b.add_argument("--ranking", type=Path, action="append", required=True)
    b.add_argument("--reuse", type=Path, action="append", default=[])
    b.add_argument("--jobs", type=int, default=2)
    b.add_argument("--size", type=int, default=12)
    b.add_argument("--retry-failed",action="store_true")
    b.add_argument("--rebase-on", type=Path, help="build outstanding slots whose selected parent has improved")
    b.add_argument("--cohort", type=int, action="append", default=[], help="process this numbered group, in the specified order")
    for p in (f,l):
        p.add_argument("link_log",type=Path)
        if p is l:
            p.add_argument("through",type=int)
        p.add_argument("output",type=Path)
        peer = p.add_mutually_exclusive_group()
        peer.add_argument("--unchanged-selection", type=Path, help="include stronger sources with exactly the scheduled archive bytes")
        peer.add_argument("--candidate-selection", type=Path, help="include stronger changed archives in this physical link and its canonical suites")
        p.add_argument("--coreutils-volume", default=CONTROL_VOLUME)
        p.add_argument("--linux-archive-cache", action="store_true", help="use warm, checksum-verified Linux archive inputs")
    f.add_argument("--interval", type=int, default=30)
    a=cli.parse_args()
    if a.mode=="build":
        build_cohorts(a.control,a.previous,a.ranking,a.directory,a.reuse,a.jobs,a.size,a.retry_failed,rebase=a.rebase_on,cohorts=a.cohort)
    elif a.mode == "follow":
        follow(a.control, a.previous, a.directory, a.link_log, a.output, a.coreutils_volume, a.interval, a.candidate_selection or a.unchanged_selection,
               allow_changed=a.candidate_selection is not None, linux_archive_cache=a.linux_archive_cache)
    else:
        with a.output.with_name(a.output.name+".lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            link_cohort(a.control,a.previous,a.link_log,a.directory,a.through,a.output,a.coreutils_volume,
                        a.candidate_selection or a.unchanged_selection, allow_changed=a.candidate_selection is not None, linux_archive_cache=a.linux_archive_cache)
