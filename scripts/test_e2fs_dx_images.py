#!/usr/bin/env python3
"""Compare a 1,200-entry ext4 directory index on canonical and multicall E2fsprogs."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
import os
from pathlib import Path
import shlex
import subprocess
from tempfile import TemporaryDirectory

from qualify_projected_archives import checked_executable
from recount_identical_ffi import traversal_facts
from test_e2fs_directory_commands import canonical
from verify_unused_type_rebase import ROOT, digest, read, write_result

FIXTURE = ROOT / "tests/e2fsprogs-dirhash/indexed-image.sh"


def compare(binary):
    binary = binary.resolve()
    checksum = digest(binary)
    profiles = {}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        for cc in ("gcc", "clang-18"):
            tools = canonical(cc)
            for mode in ("argv0", "subcommand"):
                stage = root / (cc + "-" + mode)
                stage.mkdir()
                for name in ("e2fsck", "debugfs"):
                    applet = stage / name
                    if mode == "argv0":
                        applet.symlink_to(binary)
                    else:
                        applet.write_text('#!/bin/sh\nexec ' + shlex.quote(str(binary)) + ' ' + name + ' "$@"\n')
                        applet.chmod(0o755)
                report = stage / "images.txt"
                subprocess.run(["sh", FIXTURE, tools["mke2fs"].parent, stage, report],
                               env=dict(os.environ, TMPDIR=str(stage)), check=True)
                rows = [line.split() for line in report.read_text().splitlines()]
                if (len(rows) != 2 or [r[1] for r in rows] != ["canonical/fs.img", "rebuilt/fs.img"]
                        or rows[0][0] != rows[1][0]):
                    raise ValueError("indexed filesystem images differ")
                profiles[cc + "/" + mode] = dict(image_sha256=rows[0][0], canonical_sha256={
                    n: digest(path) for n, path in tools.items()})
    if digest(binary) != checksum:
        raise ValueError("tested executable changed during directory-index comparisons")
    return dict(binary_sha256=checksum, fixture_sha256=digest(FIXTURE), entries=1200, profiles=profiles)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("control", type=Path)
    sources = cli.add_mutually_exclusive_group(required=True)
    sources.add_argument("--group", type=Path)
    sources.add_argument("--control-elf", type=Path)
    cli.add_argument("output", type=Path)
    a = cli.parse_args()
    if a.group:
        binary = a.group / "linked/rustbox"
        linked, _ = checked_executable(a.control, a.group / "selection.json", a.group / "verified.json", binary)
        for name in ("e2fsck", "debugfs"):
            items = [v["pilot"] for k, v in linked.items() if Path(k).name == "lib" + name + "_audit.a"]
            if len(items) != 1 or "e2fs-dx-countlimit" not in traversal_facts(items[0]):
                raise ValueError(f"missing bounded directory-index implementation in {name}")
    else:
        binary = a.control_elf
        if digest(binary) != read(a.control)["binary"]["sha256"]:
            raise ValueError("wrong multicall control")
    write_result(a.output, compare(binary))
