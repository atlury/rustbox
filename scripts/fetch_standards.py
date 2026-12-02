#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Fetch and pin POSIX.1-2024 (Issue 8, susv5.tar.bz2) and Sortix os-test into work/standards/."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK_STANDARDS = ROOT / "work" / "standards"
STANDARDS_MANIFEST = ROOT / "upstream" / "standards.json"

SUSV5_URL = "https://pubs.opengroup.org/onlinepubs/9799919799.2024edition/download/susv5.tar.bz2"
OS_TEST_URL = "https://gitlab.com/sortix/os-test.git"
OS_TEST_COMMIT = "bf46691f94f303544395cf2443c27003658b9320"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_susv5() -> tuple[Path, str, int]:
    tar_path = WORK_STANDARDS / "susv5.tar.bz2"
    extract_dir = WORK_STANDARDS / "posix-2024"
    WORK_STANDARDS.mkdir(parents=True, exist_ok=True)
    if not tar_path.exists():
        print(f"Downloading {SUSV5_URL} -> {tar_path} ...", flush=True)
        req = urllib.request.Request(SUSV5_URL, headers={"User-Agent": "rustbox-standards-fetch/1.0"})
        with urllib.request.urlopen(req, timeout=120) as resp, tar_path.open("wb") as out:
            while True:
                chunk = resp.read(1 << 16)
                if not chunk:
                    break
                out.write(chunk)
    digest = sha256_file(tar_path)
    size = tar_path.stat().st_size
    if not (extract_dir / "mindex.html").exists():
        extract_dir.mkdir(parents=True, exist_ok=True)
        print(f"Extracting {tar_path} -> {extract_dir} ...", flush=True)
        subprocess.run(["tar", "-xjf", str(tar_path), "-C", str(extract_dir)], check=True)
        # Flatten if susv5 tar wraps inside a single susv5* directory
        if not (extract_dir / "mindex.html").exists():
            subs = [p for p in extract_dir.iterdir() if p.is_dir() and (p / "mindex.html").exists()]
            if subs:
                sub = subs[0]
                for child in list(sub.iterdir()):
                    child.rename(extract_dir / child.name)
                sub.rmdir()
    return extract_dir, digest, size


def ensure_os_test() -> Path:
    dest = WORK_STANDARDS / "os-test"
    if not (dest / ".git").exists():
        if dest.exists():
            subprocess.run(["rm", "-rf", str(dest)], check=True)
        print(f"Cloning {OS_TEST_URL} -> {dest} ...", flush=True)
        subprocess.run(["git", "clone", OS_TEST_URL, str(dest)], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", "--detach", OS_TEST_COMMIT], check=True)
    head = subprocess.run(
        ["git", "-C", str(dest), "rev-parse", "HEAD"],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    ).stdout.strip()
    if head != OS_TEST_COMMIT:
        raise RuntimeError(f"os-test HEAD mismatch: {head} != {OS_TEST_COMMIT}")
    return dest


def main() -> int:
    posix_dir, susv5_sha, susv5_bytes = ensure_susv5()
    os_test_dir = ensure_os_test()

    volumes = {
        v: len(list((posix_dir / v).glob("*.html")))
        for v in ("basedefs", "functions", "utilities", "xrat")
    }
    manifest = {
        "schema": 1,
        "standards": {
            "posix-2024": {
                "edition": "POSIX.1-2024 / IEEE Std 1003.1-2024 / Issue 8",
                "url": SUSV5_URL,
                "archive": "susv5.tar.bz2",
                "bytes": susv5_bytes,
                "sha256": susv5_sha,
                "volumes_html_counts": volumes,
                "notice": "Downloaded archive and HTML remain outside Git under work/standards/.",
            },
            "os-test": {
                "url": OS_TEST_URL,
                "commit": OS_TEST_COMMIT,
                "posix_parse_c_sha256": sha256_file(os_test_dir / "posix-parse" / "posix-parse.c"),
                "include_api_count": len(list((os_test_dir / "include").glob("*.api"))),
                "suites": sorted(p.name for p in os_test_dir.iterdir() if p.is_dir() and not p.name.startswith(".")),
                "notice": "Cloned outside Git under work/standards/os-test/.",
            },
        },
    }
    STANDARDS_MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print("Wrote", STANDARDS_MANIFEST)
    print("POSIX-2024 HTML counts:", volumes)
    print("os-test .api count:", manifest["standards"]["os-test"]["include_api_count"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
