#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run TLC model checker against all Rustbox TLA+ specs in proofs/tla/."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TLA_DIR = ROOT / "proofs" / "tla"
EVIDENCE_OUT = ROOT / "evidence" / "tla-model-checking.json"
DEFAULT_JAR = Path("/tmp/tla2tools.jar")
JAR_URL = "https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar"

MODELS = [
    ("ArCreate.tla", "ArCreate_Buggy.cfg", False),
    ("ArCreate.tla", "ArCreate_Fixed.cfg", True),
    ("BisonUpdate.tla", "BisonUpdate_Buggy.cfg", False),
    ("BisonUpdate.tla", "BisonUpdate_Fixed.cfg", True),
    ("AwkFileReopen.tla", "AwkFileReopen_Buggy.cfg", False),
    ("AwkFileReopen.tla", "AwkFileReopen_Fixed.cfg", True),
    ("FlockAlarmRace.tla", "FlockAlarmRace_Buggy.cfg", False),
    ("FlockAlarmRace.tla", "FlockAlarmRace_Fixed.cfg", True),
    ("TimeoutChildRace.tla", "TimeoutChildRace_Buggy.cfg", False),
    ("TimeoutChildRace.tla", "TimeoutChildRace_Fixed.cfg", True),
    ("Ext4MmpMutex.tla", "Ext4MmpMutex_Buggy.cfg", False),
    ("Ext4MmpMutex.tla", "Ext4MmpMutex_Fixed.cfg", True),
    ("E2fsckUndoAndRestart.tla", "E2fsckUndoAndRestart_Buggy.cfg", False),
    ("E2fsckUndoAndRestart.tla", "E2fsckUndoAndRestart_Fixed.cfg", True),
    ("FreestandingSlabAlloc.tla", "FreestandingSlabAlloc.cfg", True),
]


def find_java() -> str:
    candidates = [
        "/opt/homebrew/opt/openjdk@21/bin/java",
        "/opt/homebrew/opt/openjdk/bin/java",
        shutil.which("java") or "",
    ]
    for cand in candidates:
        if cand and Path(cand).is_file():
            try:
                res = subprocess.run([cand, "-version"], capture_output=True, text=True, timeout=5)
                if res.returncode == 0:
                    return cand
            except OSError:
                continue
    raise RuntimeError("No working Java runtime found; install OpenJDK 21 to run TLC.")


def ensure_tla2tools() -> Path:
    env_jar = os.environ.get("TLA2TOOLS_JAR")
    if env_jar and Path(env_jar).is_file():
        return Path(env_jar)
    if DEFAULT_JAR.is_file() and DEFAULT_JAR.stat().st_size > 100_000:
        return DEFAULT_JAR
    urllib.request.urlretrieve(JAR_URL, DEFAULT_JAR)
    return DEFAULT_JAR


def main() -> int:
    java = find_java()
    jar = ensure_tla2tools()
    results = []
    all_ok = True

    with tempfile.TemporaryDirectory(prefix="tlc-run-") as tmpdir:
        for spec_name, cfg_name, expect_pass in MODELS:
            metadir = Path(tmpdir) / f"meta-{cfg_name}"
            metadir.mkdir(parents=True, exist_ok=True)
            cmd = [
                java,
                "-XX:+UseParallelGC",
                "-cp",
                str(jar),
                "tlc2.TLC",
                "-workers",
                "2",
                "-cleanup",
                "-metadir",
                str(metadir),
                "-config",
                str(TLA_DIR / cfg_name),
                str(TLA_DIR / spec_name),
            ]
            proc = subprocess.run(cmd, cwd=TLA_DIR, capture_output=True, text=True, timeout=60)
            out = proc.stdout + "\n" + proc.stderr
            gen_m = re.search(r"(\d+)\s+states generated,\s+(\d+)\s+distinct states found", out)
            generated = int(gen_m.group(1)) if gen_m else 0
            distinct = int(gen_m.group(2)) if gen_m else 0
            err_line = next(
                (ln.strip() for ln in out.splitlines() if ln.startswith("Error:")),
                None,
            )
            infra_markers = (
                "JavaException",
                "SocketException",
                "Operation not permitted",
                "Permission denied",
                "Could not find or load main class",
                "Failed to launch",
            )
            has_infra_err = (generated == 0) or any(m in out for m in infra_markers)
            has_violation = any(
                tok in out
                for tok in (
                    "Invariant ",
                    " is violated",
                    "Temporal properties were violated",
                    "Deadlock reached",
                )
            )
            passed = (not has_infra_err) and (proc.returncode == 0) and ("No error has been found." in out)
            caught_expected_bug = (not has_infra_err) and (proc.returncode != 0) and has_violation
            if has_infra_err:
                ok = False
                verdict = "INFRA_ERROR"
                kind = f"INFRA_ERROR ({err_line or f'rc={proc.returncode}, generated={generated}'})"
            elif expect_pass:
                ok = passed
                verdict = "PASS" if ok else "MISMATCH"
                kind = "CLEAN" if passed else f"UNEXPECTED_FAIL ({err_line or f'rc={proc.returncode}'})"
            else:
                ok = caught_expected_bug
                verdict = "CAUGHT" if ok else "MISSED"
                kind = f"CAUGHT ({err_line or f'rc={proc.returncode}'})" if ok else f"NO_PROPERTY_VIOLATION ({err_line or f'rc={proc.returncode}'})"
            if not ok:
                all_ok = False
            row = {
                "spec": spec_name,
                "config": cfg_name,
                "expect_pass": expect_pass,
                "tlc_passed": passed,
                "caught_violation": caught_expected_bug,
                "infra_error": has_infra_err,
                "verdict": verdict,
                "matched_expectation": ok,
                "states_generated": generated,
                "distinct_states": distinct,
                "error_summary": err_line,
            }
            results.append(row)
            status = "OK" if ok else "MISMATCH"
            print(f"[{status}] {cfg_name:32s} -> {kind} (distinct={distinct}, generated={generated})")

    report = {
        "tlc_total_runs": len(results),
        "all_matched_expectation": all_ok,
        "fixed_models_clean": sum(1 for r in results if r["expect_pass"] and r["tlc_passed"]),
        "buggy_models_reproduced": sum(
            1 for r in results if (not r["expect_pass"]) and r["caught_violation"]
        ),
        "infra_errors": sum(1 for r in results if r["infra_error"]),
        "models": results,
    }
    EVIDENCE_OUT.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
