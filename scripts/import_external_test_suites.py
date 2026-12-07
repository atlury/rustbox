#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Deterministically import pure-text black-box CLI tests from rbox, rboxv, and rboxc."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests" / "imported"

RBOX_SRC = Path("/Users/atlury/Desktop/rbox")
RBOXV_SRC = Path("/Users/atlury/Desktop/rboxv")
RBOXC_SRC = Path("/tmp/rboxc-suite")

SKIP_SUFFIXES = {".o", ".a", ".so", ".dylib", ".pyc", ".pyo", ".exe", ".bin"}
SKIP_DIRS = {"__pycache__", ".git", ".lake", "target", "node_modules"}

RBOXV_CLI_FILES = [
    "gnu_oracle.py",
    "unzip-cli.py",
    "unzip-invocation.py",
    "unzip-runtime.py",
    "head-audit.py",
    "head-integration.py",
    "head-line-boundary.py",
    "passwd.py",
    "chpasswd.py",
    "xz-cli.py",
    "xxd-integration.py",
    "which-integration.py",
    "patch-cli.py",
    "bzip2-cli.py",
    "patch-backup-options.py",
    "install-debug.py",
    "install_debug_cases.py",
    "sed-close-constraint.py",
    "cp-recursive-audit.py",
]

RBOXV_CONTRACT_DOCS = [
    "unzip.md",
    "ssl-client.md",
    "passwd.md",
    "chpasswd.md",
    "head-audit.md",
    "sed-inplace-permissions.md",
    "install-attributes.md",
    "cp-parents.md",
]


def is_text_source(p: Path) -> bool:
    if not p.is_file() or p.is_symlink():
        return False
    if p.suffix.lower() in SKIP_SUFFIXES:
        return False
    data = p.read_bytes()
    if b"\x00" in data[:1024] and not p.suffix in {".test"}:
        # Check for ELF/Mach-O magic; skip compiled binaries
        if data.startswith((b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"!<arch>")):
            return False
    return True


def copy_file(src: Path, dst: Path) -> int:
    if not is_text_source(src):
        return 0
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    return 1


def copy_tree(src_dir: Path, dst_dir: Path) -> int:
    count = 0
    if not src_dir.is_dir():
        return 0
    for item in sorted(src_dir.rglob("*")):
        if any(part in SKIP_DIRS for part in item.parts):
            continue
        if item.is_file():
            rel = item.relative_to(src_dir)
            count += copy_file(item, dst_dir / rel)
    return count


def ensure_rboxc() -> None:
    if (RBOXC_SRC / ".git").is_dir():
        return
    subprocess.run(
        ["git", "clone", "--depth", "1", "https://github.com/atlury/rboxc.git", str(RBOXC_SRC)],
        check=True,
        timeout=120,
    )


def main() -> int:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True, exist_ok=True)

    counts: dict[str, int] = {}

    # 1. rbox
    rbox_out = OUT / "rbox"
    n_rbox = 0
    if RBOX_SRC.is_dir():
        for name in ("posix_tests.rs", "property_tests.rs"):
            n_rbox += copy_file(RBOX_SRC / "tests" / name, rbox_out / "tests" / name)
        n_rbox += copy_tree(RBOX_SRC / "tests" / "posix", rbox_out / "tests" / "posix")
        n_rbox += copy_tree(RBOX_SRC / "tests" / "gnu", rbox_out / "tests" / "gnu")
        n_rbox += copy_file(
            RBOX_SRC / "scripts" / "test-gnu-coreutils.sh",
            rbox_out / "scripts" / "test-gnu-coreutils.sh",
        )
    counts["rbox"] = n_rbox

    # 2. rboxv
    rboxv_out = OUT / "rboxv"
    n_rboxv = 0
    if RBOXV_SRC.is_dir():
        n_rboxv += copy_tree(RBOXV_SRC / "tests" / "sandbox", rboxv_out / "sandbox")
        for doc in RBOXV_CONTRACT_DOCS:
            n_rboxv += copy_file(RBOXV_SRC / "docs" / "contracts" / doc, rboxv_out / "contracts" / doc)
        for script in RBOXV_CLI_FILES:
            n_rboxv += copy_file(RBOXV_SRC / "tests" / script, rboxv_out / "cli" / script)
    counts["rboxv"] = n_rboxv

    # 3. rboxc
    ensure_rboxc()
    rboxc_out = OUT / "rboxc"
    n_rboxc = 0
    for p in sorted((RBOXC_SRC / "tests").glob("*.py")):
        n_rboxc += copy_file(p, rboxc_out / "tests" / p.name)
    n_rboxc += copy_tree(RBOXC_SRC / "tests" / "gnu", rboxc_out / "tests" / "gnu")
    counts["rboxc"] = n_rboxc

    total_bytes = sum(f.stat().st_size for f in OUT.rglob("*") if f.is_file())
    print(f"Imported external test files: {counts}, total={total_bytes / (1024 * 1024):.2f} MiB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
