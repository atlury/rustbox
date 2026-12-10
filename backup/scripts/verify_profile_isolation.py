#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Phase 1 gate: prove unselected families & embedded data are absent from compiled profile binaries."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / "specs" / "applet-security-manifest.json"
OUT_PATH = ROOT / "evidence" / "profile-isolation.json"


def check_profile(
    profile: str,
    cargo_features: str,
    expected_count: int,
    required_applets: list[str],
    forbidden_applets: list[str],
    forbidden_symbol_substrings: list[str],
) -> dict:
    cmd = [
        "cargo", "build", "--offline", "--bin", "rustbox",
        "--no-default-features", "--features", cargo_features,
        "--target-dir", str(ROOT / "target" / f"profile-{profile}"),
    ]
    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        raise RuntimeError(f"Build failed for {profile}:\n{proc.stderr}")

    bin_path = ROOT / "target" / f"profile-{profile}" / "debug" / "rustbox"
    size_bytes = bin_path.stat().st_size

    lst = subprocess.run([str(bin_path), "--list"], capture_output=True, text=True, timeout=10, check=True)
    applets = [ln.strip() for ln in lst.stdout.splitlines() if ln.strip()]

    nm_out = subprocess.run(["nm", "-C", str(bin_path)], capture_output=True, text=True, timeout=30)
    sym_text = nm_out.stdout

    missing_req = [a for a in required_applets if a not in applets]
    leaked_app = [a for a in forbidden_applets if a in applets]
    leaked_syms = [s for s in forbidden_symbol_substrings if s in sym_text]

    # Verify forbidden applets actually fail with exit 127 at runtime
    runtime_rejected = True
    for fa in forbidden_applets[:5]:
        r = subprocess.run([str(bin_path), fa, "--help"], capture_output=True, timeout=10)
        if r.returncode != 127:
            runtime_rejected = False

    ok = (
        len(applets) == expected_count
        and not missing_req
        and not leaked_app
        and not leaked_syms
        and runtime_rejected
    )
    return {
        "profile": profile,
        "cargo_features": cargo_features,
        "expected_count": expected_count,
        "actual_count": len(applets),
        "binary_bytes": size_bytes,
        "missing_required": missing_req,
        "leaked_applets": leaked_app,
        "leaked_symbols": leaked_syms,
        "runtime_rejected_127": runtime_rejected,
        "pass": ok,
    }


def main() -> int:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    applets = manifest["applets"]
    exp_kb = sum(1 for a in applets if "kernel-builder" in a["profiles"])
    exp_ms = sum(1 for a in applets if "modern-storage" in a["profiles"])
    exp_rt = sum(1 for a in applets if "rustbox-target" in a["profiles"])
    exp_min = sum(1 for a in applets if a["family"] == "fam-coreutils")

    rows = [
        check_profile(
            "kernel-builder",
            "profile-kernel-builder",
            exp_kb,
            ["bison", "flex", "m4", "gawk", "file", "tar", "cpio", "xz", "zstd", "readelf", "curl", "wget"],
            ["sh", "make", "mount", "umount", "fdisk", "sfdisk", "swapon", "swapoff", "losetup", "wipefs", "setpriv", "getfacl"],
            [
                "rustbox_applets::fdisk::",
                "rustbox_applets::sfdisk::",
                "rustbox_applets::mount::",
                "rustbox_applets::swapon::",
                "rustbox_applets::wipefs::",
                "rustbox_applets::setpriv::",
                "rustbox_applets::acl_tools::",
            ],
        ),
        check_profile(
            "modern-storage",
            "profile-modern-storage",
            exp_ms,
            ["mount", "umount", "fdisk", "sfdisk", "swapon", "swapoff", "blkid", "lsblk", "losetup", "wipefs", "setpriv", "getfacl"],
            ["sh", "make", "bison", "flex", "m4", "gawk", "file", "tar", "cpio", "xz", "zstd", "readelf", "pkgconf", "curl", "wget"],
            [
                "rustbox_applets::bison_cmd::",
                "rustbox_applets::flex_cmd::",
                "rustbox_applets::gawk::",
                "rustbox_applets::file_cmd::",
                "rustbox_applets::wave30_catalog::",
                "rustbox_applets::tar::",
                "rustbox_applets::xz_cmd::",
                "rustbox_applets::zstd_cmd::",
                "rustbox_applets::net_fetch::",
            ],
        ),
        check_profile(
            "fam-coreutils",
            "fam-coreutils",
            exp_min,
            ["cat", "ls", "cp", "mv", "rm", "sed", "grep", "diff"],
            ["sh", "make", "mount", "fdisk", "bison", "file", "tar", "less", "flock", "curl", "wget"],
            [
                "rustbox_applets::fdisk::",
                "rustbox_applets::bison_cmd::",
                "rustbox_applets::file_cmd::",
                "rustbox_applets::tar::",
                "rustbox_applets::net_fetch::",
            ],
        ),
        check_profile(
            "rustbox-target",
            "profile-rustbox-target",
            exp_rt,
            ["bison", "file", "tar", "curl", "wget", "mount", "fdisk", "sfdisk", "swapon", "setpriv", "getfacl"],
            ["sh", "make", "su", "mke2fs", "telnetd", "modprobe", "ed", "tmux"],
            [],
        ),
    ]

    all_pass = all(r["pass"] for r in rows)
    git_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    report = {"schema": 1, "git_commit": git_commit, "all_pass": all_pass, "profiles": rows}
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for r in rows:
        status = "PASS" if r["pass"] else "FAIL"
        print(
            f"[{status}] {r['profile']}: applets={r['actual_count']}/{r['expected_count']} "
            f"bytes={r['binary_bytes']} leaked_applets={len(r['leaked_applets'])} "
            f"leaked_syms={len(r['leaked_symbols'])}"
        )
    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
