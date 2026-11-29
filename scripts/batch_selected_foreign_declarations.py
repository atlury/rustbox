#!/usr/bin/env python3
"""Cold-build and independently replay rustc dead-declaration diagnostics for a batch."""
# SPDX-License-Identifier: 0BSD
import argparse
import fcntl
from hashlib import sha256
import json
from pathlib import Path
from subprocess import SubprocessError

from build_checked_errno import replay
from build_current_foreign_declarations import SCANNER
from build_selected_foreign_declarations import build, recorded
from direct_source_pair import direct_receipt
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import ROOT, digest, read, write_result


@census_scanners()
def run(control, previous, ranking, store, ledger, keys, reuse=()):
    base, release, ranked = read(previous), read(control), read(ranking)
    if base["parent_link_sha256"] != digest(control) or ranked["link_report_sha256"] != digest(control):
        raise ValueError("ranking and compiler selection require the same release")
    # A ranking may predate the selected parent. Use it only to choose which
    # archives to ask rustc about; every diagnostic uses the actual parent.
    estimates = {r["archive"] for r in ranked["archives"] if r["candidate_pointer_types"] > 0}
    if not keys or len(set(keys)) != len(keys) or not set(keys) <= estimates:
        raise ValueError("expected distinct archive keys from the ranking")
    existing = {}
    for folder in reuse:
        row = read(folder / "pilot.json")
        if (row["archive"] in existing or "selected_foreign_declarations" not in row
                or row["foreign_declaration_parent"] != base["archives"].get(row["archive"], {}).get("pilot")):
            raise ValueError("prebuilt declaration archive requires its exact selected parent")
        existing[row["archive"]] = folder
    store.mkdir(parents=True, exist_ok=True)
    ledger.parent.mkdir(parents=True, exist_ok=True)
    with ledger.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        provenance = dict(control=digest(control), selection=digest(previous), ranking=digest(ranking), archives=keys)
        report = read(ledger) if ledger.is_file() else dict(inputs=provenance, verified={}, failures={})
        if report["inputs"] != provenance:
            raise ValueError("batch receipt belongs to different inputs")
        for key in keys:
            parent = base["archives"].get(key, {}).get("pilot")
            origin = release["source_library_sha256"][key]
            fingerprint = sha256(json.dumps([key, origin, parent], sort_keys=True).encode()).hexdigest()[:24]
            folder = existing.get(key, store / (Path(key).stem + "-" + fingerprint))
            with folder.with_suffix(".lock").open("a") as archive_lock:
                fcntl.flock(archive_lock, fcntl.LOCK_EX)
                try:
                    if not folder.exists():
                        build(control, key, parent, folder)
                    row = read(folder / "pilot.json")
                    facts = row["selected_foreign_declarations"]
                    check = direct_receipt(control, key, recorded(row)) if "rustc_archive" in row else replay(control, key, transform=recorded(row))
                    if (row != dict(check, candidate_sha256=digest(folder / Path(key).name))
                            or parent != row["foreign_declaration_parent"] or facts["scanner_source_sha256"] != digest(SCANNER)
                            or row["raw_pointer_types_removed"] != (parent or {}).get("raw_pointer_types_removed", 0) + facts["raw_pointer_types_removed"]):
                        raise ValueError("cold receipt differs from independent source replay")
                    report["verified"][key] = dict(directory=str(folder.resolve().relative_to(ROOT)),
                          pilot_sha256=digest(folder / "pilot.json"), candidate_sha256=row["candidate_sha256"],
                          matches_parent=row["candidate_sha256"] == (parent or {}).get("candidate_sha256", origin),
                          gain=facts["raw_pointer_types_removed"], declarations=facts["declarations_removed"])
                    report["failures"].pop(key, None)
                except (ValueError, OSError, KeyError, SubprocessError) as error:
                    report["verified"].pop(key, None)
                    report["failures"][key] = str(error)
                write_result(ledger, report)
                print(Path(key).name, report["verified"].get(key, report["failures"].get(key)), flush=True)
    return report


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "previous", "ranking", "store", "ledger"):
        cli.add_argument(name, type=Path)
    cli.add_argument("archives", nargs="+")
    cli.add_argument("--reuse", type=Path, action="append", default=[], help="verified cold archive on this exact compiler parent")
    a = cli.parse_args()
    result = run(a.control, a.previous, a.ranking, a.store, a.ledger, a.archives, a.reuse)
    raise SystemExit(bool(result["failures"]))
