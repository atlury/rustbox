#!/usr/bin/env python3
"""Check a whole package plan, archive ownership, empty passes, and resumable output pins."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_package_pointer_wave import build_wave, wave_plan
from package_pointer_batches import compiler_keys
from run_package_pointer_wave import qualify_inputs
from verify_unused_type_rebase import ROOT, digest, read, write_result


def check(control, source):
    queue = ROOT / "batches/package-pointer-queue.json"
    plans = [wave_plan(control, source, queue, index) for index in range(1, 5)]
    assert [len(p["public_names"]) for p in plans] == [100, 6, 100, 55]
    assert [len(p["archives"]) for p in plans] == [18, 6, 10, 4]
    assert len({k for plan in plans for k in plan["archives"]}) == 38
    from build_ffi_cohort import ASCII_CASE, EXCLUSIVE_OPTIONS
    for plan in plans[2:]:
        pending = plan["pending_passes"]
        assert set(pending) == {k for k, status in plan["archives"].items() if status == "pending"}
        assert plan["ascii_ranking_sha256"] == digest(ROOT / "evidence/util-linux-ascii-case-ranked.json")
        for targets in pending.values():
            assert targets and targets == [n for n in (EXCLUSIVE_OPTIONS, ASCII_CASE) if n in targets]
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        original = read(source)
        empty = root / "empty.json"
        write_result(empty, dict(original, archives={}))
        # The forced cache miss must send only this wave's actual cold archives
        # to the linker and then validate that exact new physical executable.
        keys = compiler_keys(control, read(queue)[0])
        changes, identical = [], []
        for k in keys:
            if k in original["archives"]:
                item = original["archives"][k]
                row = item["pilot"]
                dest = identical if row["candidate_sha256"] == row["control_sha256"] else changes
                dest.append(ROOT / item["directory"])
        assert changes
        groups = [root / "unrelated"]
        match = {"group": str(root / "physical")}
        with patch("run_package_pointer_wave.select", side_effect=[None, match]) as lookup, \
                patch("run_package_pointer_wave.qualify") as link:
            assert qualify_inputs(control, source, queue, 1, empty, root / "log", root, groups) == match
            assert lookup.call_args.args[-1] == [root / "physical"]
            assert link.call_args.args[:5] == (control, empty, root / "log", root / "physical", changes)
            assert link.call_args.kwargs == dict(extra_identical=identical, linux_archive_cache=True)
        key = next(k for k,v in plans[0]["archives"].items() if v == "applied")
        for name in ("archive", "control_sha256"):
            row = original["archives"][key]["pilot"].copy()
            row[name] = "wrong input"
            test = dict(original, archives={**original["archives"], key: {"pilot": row}})
            pin = root / "bad.json"
            write_result(pin, test)
            try:
                wave_plan(control, pin, queue, 1)
            except ValueError as exc:
                assert "different compiler release" in str(exc)
            else:
                raise AssertionError("accepted a foreign archive")
        # Reuse a complete wave when the pinned selection contains one.
        # A no-work replay must return the original selection and leave all bytes intact.
        for plan in plans:
            if "pending" in plan["archives"].values():
                continue
            out = root / str(plan["wave"])
            identity = digest(source)
            assert build_wave(control, source, queue, plan["wave"], out) == source
            assert digest(source) == identity and not (out / "archives.json").exists()
            changed = dict(read(out / "plan.json"), source_sha256="different")
            write_result(out / "plan.json", changed)
            try:
                build_wave(control, source, queue, plan["wave"], out)
            except ValueError as exc:
                assert "another wave" in str(exc)
            else:
                raise AssertionError("resumed stale wave plan")
    print("Four public waves and all 38 compiler inputs checked.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "source"):
        cli.add_argument(name, type=Path)
    a = cli.parse_args()
    check(a.control, a.source)
