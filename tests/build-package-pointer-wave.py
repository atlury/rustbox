#!/usr/bin/env python3
"""Check a whole package plan, archive ownership, empty passes, and resumable output pins."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from build_package_pointer_wave import build_wave, wave_plan
from verify_unused_type_rebase import ROOT, digest, read, write_result


def check(control, source):
    queue = ROOT / "batches/package-pointer-queue.json"
    plans = [wave_plan(control, source, queue, index) for index in range(1, 5)]
    assert [len(p["public_names"]) for p in plans] == [100, 6, 100, 55]
    assert [len(p["archives"]) for p in plans] == [18, 6, 10, 4]
    assert len({k for plan in plans for k in plan["archives"]}) == 38
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        original = read(source)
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
