#!/usr/bin/env python3
"""Check POSIX and raw ACL bytes across canonical and Rustbox debugfs on identical images."""
# SPDX-License-Identifier: LGPL-2.0-only
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

from qualify_ffi_cohort import remaining_passes
from qualify_projected_archives import checked_executable
from test_e2fs_directory_commands import canonical
from verify_unused_type_rebase import digest, read, write_result


def compare(elf):
    oracles = {cc: canonical(cc) for cc in ("gcc", "clang-18")}
    profiles = {}
    entries = [(1, 7, 0), (2, 4, 12345), (4, 5, 0), (8, 6, 0xfffffffe), (16, 4, 0), (32, 1, 0)]
    posix = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
    disk = struct.pack("<I", 1) + b"".join(struct.pack("<HHI", *e) if e[0] in (2, 8) else struct.pack("<HH", *e[:2]) for e in entries)
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = dict(PATH="/usr/bin:/bin", HOME=tmp, TZ="UTC", LC_ALL="C", E2FSPROGS_FAKE_TIME="1700000000")
        seed = root / "seed"
        with seed.open("wb") as stream:
            stream.truncate(8 << 20)
        subprocess.run([oracles["gcc"]["mke2fs"], "-qF", "-t", "ext4", seed], cwd=root, env=env, check=True, capture_output=True)
        (root / "posix").write_bytes(posix)
        (root / "disk").write_bytes(disk)
        script = ["mkdir /item"]
        for label in ("access", "default"):
            attr = "system.posix_acl_" + label
            script += [f"ea_set -f posix /item {attr}", f"ea_get -r -f {label}.disk /item {attr}",
                       f"ea_set -r -f disk /item {attr}", f"ea_get -f {label}.posix /item {attr}"]
        (root / "commands").write_text("\n".join(script) + "\n")
        def exercise(program, args):
            for name in ("access.disk", "default.disk", "access.posix", "default.posix"):
                (root / name).unlink(missing_ok=True)
            shutil.copyfile(seed, root / "image")
            p = subprocess.run([*args, "-w", "-f", "commands", "image"], executable=program, cwd=root, env=env,
                               capture_output=True, check=True, timeout=180)
            for label in ("access", "default"):
                if (root / (label + ".disk")).read_bytes() != disk or (root / (label + ".posix")).read_bytes() != posix:
                    raise ValueError(f"{label} ACL encoding or decoding differs")
            return dict(image_sha256=digest(root / "image"), stdout_sha256=sha256(p.stdout).hexdigest(),
                        stderr_sha256=sha256(p.stderr).hexdigest())
        for cc, tools in oracles.items():
            oracle = exercise(tools["debugfs"], ["debugfs"])
            for mode, args in (("subcommand", ["rustbox", "debugfs"]), ("argv0", ["debugfs"])):
                if exercise(elf, args) != oracle:
                    raise ValueError(f"{cc} and {mode} differ on the ACL filesystem image")
                profiles[cc + "/" + mode] = oracle
    return dict(profiles=profiles, binary_sha256=digest(elf), driver_sha256=digest(Path(__file__)),
                canonical_sha256={cc: digest(t["debugfs"]) for cc, t in oracles.items()},
                acl_output_comparisons=4 * len(profiles), image_comparisons=len(profiles))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control", type=Path)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--group", type=Path)
    choice.add_argument("--control-elf", type=Path)
    parser.add_argument("output", type=Path)
    a = parser.parse_args()
    if a.group:
        elf = a.group / "linked/rustbox"
        linked, _ = checked_executable(a.control, a.group / "selection.json", a.group / "verified.json", elf)
        if not any(Path(k).name == "libdebugfs_audit.a" and not remaining_passes(v["pilot"], ["e2fs-acl-bytes"])
                   for k, v in linked.items()):
            raise ValueError("selected debugfs archive must include the bounded ACL codec")
    else:
        elf = a.control_elf
        if digest(elf) != read(a.control)["binary"]["sha256"]:
            raise ValueError("unexpected multicall control")
    write_result(a.output, compare(elf.resolve()))
