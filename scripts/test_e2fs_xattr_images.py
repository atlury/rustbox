#!/usr/bin/env python3
"""Compare inode-body, external-block and EA-inode attributes on identical ext4 images."""
# SPDX-License-Identifier: LGPL-2.0-only
import argparse
from hashlib import sha256
from pathlib import Path
import re
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

from qualify_ffi_cohort import remaining_passes
from qualify_projected_archives import checked_executable
from test_e2fs_directory_commands import canonical
from verify_unused_type_rebase import digest, read, write_result


def compare(elf):
    programs = {cc: canonical(cc) for cc in ("gcc", "clang-18")}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = dict(PATH="/usr/bin:/bin", HOME=tmp, LC_ALL="C", TZ="UTC", E2FSPROGS_FAKE_TIME="1700000000")
        seed = root / "seed"
        with seed.open("wb") as stream:
            stream.truncate(16 << 20)
        subprocess.run([programs["gcc"]["mke2fs"], "-qF", "-t", "ext4", "-I", "256", "-b", "1024",
                        "-O", "ea_inode", "-U", "00000000-0000-4000-8000-000000000001",
                        "-E", "lazy_itable_init=0,lazy_journal_init=0,hash_seed=00000000-0000-4000-8000-000000000002", seed], cwd=root, env=env, check=True, capture_output=True)
        entries = [("user." + "x" * n, bytes((i + n) % 256 for i in range(size)))
                   for n, size in ((1, 1), (3, 3), (4, 16), (5, 40), (31, 200), (63, 301), (127, 1024))]
        commands = ["mkdir /item"]
        for i, (name, payload) in enumerate(entries):
            (root / f"in{i}").write_bytes(payload)
            commands.extend([f"ea_set -f in{i} /item {name}", f"ea_get -f early{i} /item {name}"])
        commands.extend(["stat /item", "ea_list /item"])
        for i, (name, _) in enumerate(entries):
            commands.append(f"ea_get -f out{i} /item {name}")
        (root / "commands").write_text("\n".join(commands) + "\n")

        def exercise(program, args):
            image = root / "image"
            shutil.copyfile(seed, image)
            for prefix in ("early", "out"):
                for i in range(len(entries)):
                    (root / f"{prefix}{i}").unlink(missing_ok=True)
            p = subprocess.run([*args, "-w", "-f", "commands", "image"], executable=program, cwd=root, env=env,
                               capture_output=True, check=True, timeout=180)
            location = re.search(rb"File ACL: ([1-9][0-9]*)", p.stdout)
            if location is None:
                raise ValueError("fixture did not allocate an external attribute block")
            with image.open("rb") as stream:
                stream.seek(int(location[1]) * 1024)
                block = stream.read(1024)
            offset, external, inline = 32, [], []
            if struct.unpack_from("<I", block)[0] != 0xea020000:
                raise ValueError("unexpected ext4 attribute block magic")
            while offset + 16 <= len(block) and block[offset:offset + 4] != bytes(4):
                name_len, _, _, inode, size, _ = struct.unpack_from("<BBHIII", block, offset)
                name = block[offset + 16:offset + 16 + name_len]
                (external if inode else inline).append((name, size))
                offset += 16 + ((name_len + 3) & ~3)
            if (b"x" * 127, 1024) not in external or not inline:
                raise ValueError("expected both an EA inode and a value stored in the attribute block")
            for i, (_, payload) in enumerate(entries):
                for prefix in ("early", "out"):
                    if (root / f"{prefix}{i}").read_bytes() != payload:
                        raise ValueError(f"xattr payload changed at {prefix}{i}")
            return dict(stdout=sha256(p.stdout).hexdigest(), stderr=sha256(p.stderr).hexdigest(), image=digest(image))

        profiles = {}
        for cc, tools in programs.items():
            oracle = exercise(tools["debugfs"], ["debugfs"])
            for mode, args in (("subcommand", ["rustbox", "debugfs"]), ("argv0", ["debugfs"])):
                if exercise(elf, args) != oracle:
                    raise ValueError(f"{cc} and {mode} differ on ext4 attribute output or image bytes")
                profiles[cc + "/" + mode] = oracle
        return dict(binary_sha256=digest(elf), driver_sha256=digest(Path(__file__)), profiles=profiles,
                    canonical_sha256={cc: digest(t["debugfs"]) for cc, t in programs.items()},
                    payload_comparisons=2 * len(entries) * len(profiles), image_comparisons=len(profiles))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("control", type=Path)
    target = cli.add_mutually_exclusive_group(required=True)
    target.add_argument("--group", type=Path)
    target.add_argument("--control-elf", type=Path)
    cli.add_argument("output", type=Path)
    a = cli.parse_args()
    if a.group:
        elf = a.group / "linked/rustbox"
        linked, _ = checked_executable(a.control, a.group / "selection.json", a.group / "verified.json", elf)
        debugfs, = (v["pilot"] for k, v in linked.items() if Path(k).name == "libdebugfs_audit.a")
        if remaining_passes(debugfs, ["e2fs-xattr-entries"]):
            raise ValueError("debugfs archive lacks the bounded xattr walk")
    else:
        elf = a.control_elf
        if digest(elf) != read(a.control)["binary"]["sha256"]:
            raise ValueError("unexpected control executable")
    write_result(a.output, compare(elf.resolve()))
