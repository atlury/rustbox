#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Positive and negative validation tests for specs/applet-security-manifest.json (Phase 0)."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_security_manifest as gm


def main() -> int:
    manifest = json.loads(gm.MANIFEST_PATH.read_text(encoding="utf-8"))

    # Positive: real repo manifest passes all structural + bijection checks
    errs = gm.validate_manifest(manifest, check_repo_bijection=True, check_release=False)
    assert not errs, f"Real manifest failed validation: {errs}"
    assert len(manifest["applets"]) == 278, f"Expected 278 applets, got {len(manifest['applets'])}"

    # Negative Rule 1: duplicate names rejected
    m1 = copy.deepcopy(manifest)
    m1["applets"].append(copy.deepcopy(m1["applets"][0]))
    e1 = gm.validate_manifest(m1, check_repo_bijection=False)
    assert any("Rule 1" in e for e in e1), f"Rule 1 not caught: {e1}"

    # Negative Rule 2: unsorted or ambiguous aliases rejected
    m2 = copy.deepcopy(manifest)
    m2["applets"][0], m2["applets"][1] = m2["applets"][1], m2["applets"][0]
    e2 = gm.validate_manifest(m2, check_repo_bijection=False)
    assert any("Rule 2" in e for e in e2), f"Rule 2 (unsorted) not caught: {e2}"

    m2b = copy.deepcopy(manifest)
    m2b["applets"][0]["canonical"] = "nonexistent-applet"
    e2b = gm.validate_manifest(m2b, check_repo_bijection=False)
    assert any("Rule 2" in e for e in e2b), f"Rule 2 (bad alias) not caught: {e2b}"

    # Negative Rule 3: selected applet whose family is disabled in profile rejected
    m3 = copy.deepcopy(manifest)
    m3["profiles"]["kernel-builder"]["families"] = [
        f for f in m3["profiles"]["kernel-builder"]["families"] if f != "fam-file-magic"
    ]
    e3 = gm.validate_manifest(m3, check_repo_bijection=False)
    assert any("Rule 3" in e for e in e3), f"Rule 3 not caught: {e3}"

    # Negative Rule 4: orphan module on disk not declared in manifest/shared_helpers rejected
    m4 = copy.deepcopy(manifest)
    m4["shared_helper_modules"].pop("dircolors_db", None)
    e4 = gm.validate_manifest(m4, check_repo_bijection=True)
    assert any("Rule 4" in e for e in e4), f"Rule 4 not caught: {e4}"

    # Negative Rule 5: privileged applet missing explicit sandbox or using in-process execution rejected
    m5 = copy.deepcopy(manifest)
    for a in m5["applets"]:
        if a["name"] == "mount":
            a["execution"] = "in-process-safe"
            a["landlock_rationale"] = ""
    e5 = gm.validate_manifest(m5, check_repo_bijection=False)
    assert any("Rule 5" in e for e in e5), f"Rule 5 not caught: {e5}"

    # Negative Rule 6: privilege request broader than recorded effects rejected
    m6 = copy.deepcopy(manifest)
    for a in m6["applets"]:
        if a["name"] == "cat":
            a["privilege"] = "root-required"
            a["execution"] = "exec-self"
    e6 = gm.validate_manifest(m6, check_repo_bijection=False)
    assert any("Rule 6" in e for e in e6), f"Rule 6 not caught: {e6}"

    # Negative Rule 7: sandboxed applet missing enforcement tests rejected
    m7 = copy.deepcopy(manifest)
    m7["applets"][10]["tests"] = []
    e7 = gm.validate_manifest(m7, check_repo_bijection=False)
    assert any("Rule 7" in e for e in e7), f"Rule 7 not caught: {e7}"

    # Negative Rule 8: quarantined/experimental applet in release profile rejected under --check-release
    m8 = copy.deepcopy(manifest)
    m8["applets"][0]["maturity"] = "quarantined"
    e8 = gm.validate_manifest(m8, check_repo_bijection=False, check_release=True)
    assert any("Rule 8" in e for e in e8), f"Rule 8 not caught: {e8}"

    print("PASS: all 9 positive + negative manifest validation tests (Rules 1-8) succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
