#!/usr/bin/env python3
"""Rebuild the selected character-table archives once, then qualify them in a single multicall."""
# SPDX-License-Identifier: 0BSD
import argparse
import fcntl
from pathlib import Path
import subprocess
import sys

from build_ffi_cohort import BASENAME, CTYPE_VALUES
from qualify_glibc_ctype_values import cold, reviewed, RANK
from qualify_gnulib_basename import RANK as PATH_RANK
from qualify_projected_archives import checked_executable
from recount_identical_ffi import traversal_facts
from test_portable_ctype_values import checked
from verify_unused_type_rebase import ROOT, digest, read, write_result


def qualify(control, selection, empty, link_log, store, output, keys, *, parents=()):
    base = read(selection)
    if (not keys or len(set(keys)) != len(keys) or base["parent_link_sha256"] != digest(control)
            or read(empty)["archives"] or not set(keys) <= read(RANK)["archives"].keys()):
        raise ValueError("unknown archive or invalid ctype compiler selection")
    oracles = checked()
    paths = read(PATH_RANK)["archives"]
    output.mkdir(parents=True, exist_ok=True)
    chosen = {}
    for root in parents:
        for path in sorted(root.glob("*/pilot.json")):
            row = read(path)
            key = row["archive"]
            if key not in keys or key not in paths or row.get("ffi_parent") != base["archives"][key]["pilot"]:
                continue
            if row.get("ffi_order") == [BASENAME] and traversal_facts(row).get(BASENAME) == paths[key]["facts"]:
                chosen[key] = path.parent
    with (output / "batch.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        records, flags = {}, []
        ledger = output / "cold.json"
        saved = read(ledger) if ledger.exists() else dict(selection_sha256=digest(selection), archives={})
        if saved["selection_sha256"] != digest(selection) or not set(saved["archives"]) <= set(keys):
            raise ValueError("cold ctype ledger belongs to different compiler inputs")
        completed = saved["archives"]
        failures = {}
        for key in keys:
            parent = ROOT / base["archives"][key]["directory"]
            if read(parent / "pilot.json") != base["archives"][key]["pilot"]:
                raise ValueError(f"selected compiler receipt changed in {key}")
            # Keep the original parent across retries when a reusable basename
            # archive appeared after this compiler slot was already completed.
            choices = [parent]
            if key in chosen:
                choices.append(chosen[key])
            if key in completed:
                prior = read(Path(completed[key]) / "pilot.json")
                choices = [p for p in choices if read(p / "pilot.json") in (prior, prior.get("ffi_parent"))]
                if not choices:
                    raise ValueError(f"completed ctype archive has different ancestry in {key}")
            try:
                folder = cold(control, choices[-1], store, include_basename=key in paths)
            except (ValueError, OSError, subprocess.CalledProcessError) as err:
                failures[key] = str(err)
                write_result(ledger, dict(selection_sha256=digest(selection), archives=completed, failures=failures))
                continue
            row = read(folder / "pilot.json")
            records[key] = row["candidate_sha256"]
            if key in completed and Path(completed[key]).resolve() != folder.resolve():
                raise ValueError(f"completed ctype archive changed in {key}")
            completed[key] = str(folder)
            write_result(ledger, dict(selection_sha256=digest(selection), archives=completed, failures=failures))
            flags += ["--identical" if row["control_sha256"] == row["candidate_sha256"] else "--replace", folder]
        if failures:
            raise ValueError(f"ctype cold builds requiring retry: {failures}")
        subprocess.run([sys.executable, "-B", ROOT / "scripts/qualify_package_rebuilds.py", control, empty, link_log,
                        output, "--linux-archive-cache", *flags], check=True)
        actual, commands = checked_executable(control, output / "selection.json", output / "verified.json", output / "linked/rustbox")
        if set(actual) != set(keys):
            raise ValueError("unexpected ctype group link inputs")
        for key,item in actual.items():
            row = item["pilot"]
            if row["candidate_sha256"] != records[key] or traversal_facts(row).get(CTYPE_VALUES) != reviewed(key, control):
                raise ValueError(f"linked archive differs from the tested character expressions in {key}")
        return dict(archives=records, binary_sha256=commands["binary_sha256"], commands=commands,
                    oracles=oracles, verified_sha256=digest(output / "verified.json"), source_selection_sha256=digest(selection))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "selection", "empty", "link_log", "store", "output"):
        cli.add_argument(name, type=Path)
    cli.add_argument("keys", nargs="+")
    cli.add_argument("--prior-basename-builds", action="append", type=Path, default=[])
    args = cli.parse_args()
    proof = qualify(args.control, args.selection, args.empty, args.link_log, args.store, args.output,
                    args.keys, parents=args.prior_basename_builds)
    write_result(args.output / "ctype.json", proof)
