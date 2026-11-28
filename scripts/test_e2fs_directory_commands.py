#!/usr/bin/env python3
"""Compare directory writes, listing, image bytes and e2fsck through both multicall entry paths."""
# SPDX-License-Identifier: LGPL-2.0-only
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from qualify_projected_archives import checked_executable
from verify_unused_type_rebase import ROOT, digest, read, write_result

PACKAGE = "e2fsprogs-1.47.4"
TOOLS = ("debugfs", "e2fsck", "mke2fs")


def canonical(cc):
    metadata = ROOT / "work/analysis" / PACKAGE / "oracle" / (cc + "-installed-metadata.json")
    if digest(metadata) != read(ROOT / "evidence" / (PACKAGE + "-oracle.json"))["installed"][cc]["metadata_sha256"]:
        raise ValueError("canonical E2fsprogs inventory changed")
    expected = {r["path"]: r["sha256"] for r in read(metadata)["records"] if r["kind"] == "elf"}
    base = Path("/rustbox-e2fsprogs") / ("stage-" + cc)
    programs = {name: base / "sbin" / name for name in TOOLS}
    if any(digest(path) != expected["sbin/" + name] for name, path in programs.items()):
        raise ValueError("canonical E2fsprogs executable changed")
    return programs


def compare(elf):
    oracles = {cc: canonical(cc) for cc in ("gcc", "clang-18")}
    records = {}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        local = root / "rustbox"
        shutil.copy2(elf, local)
        if digest(local) != digest(elf):
            raise ValueError("staged executable differs from the selected ELF")
        env = dict(PATH="/usr/bin:/bin", HOME=temp, TZ="UTC", LC_ALL="C",
                   E2FSPROGS_FAKE_TIME="1700000000", E2FSCK_TIME="1700000000")
        payload = bytes(range(256))
        (root / "payload").write_bytes(payload)
        names = [f"entry-{i:03d}".encode() for i in range(150)] + [b"raw-\xff"]
        script = [b"mkdir /items", *(b"write payload /items/" + n for n in names), b"rm /items/entry-077"]
        (root / "commands").write_bytes(b"\n".join(script) + b"\n")
        for size in (1024, 4096):
            seed = root / "seed.img"
            with seed.open("wb") as stream:
                stream.truncate(16 << 20)
            subprocess.run([oracles["gcc"]["mke2fs"], "-qF", "-t", "ext4", "-O", "metadata_csum",
                            "-E", "lazy_itable_init=0,lazy_journal_init=0,hash_seed=00000000-0000-4000-8000-000000000002",
                            "-U", "00000000-0000-4000-8000-000000000001", "-b", str(size), seed],
                           cwd=root, env=env, check=True, capture_output=True, timeout=180)
            for cc, tools in oracles.items():
                def exercise(mode):
                    shutil.copyfile(seed, root / "fs.img")
                    result = []
                    for name, args in (
                        ("debugfs", ["-w", "-f", "commands", "fs.img"]),
                        ("debugfs", ["-R", "ls -p /items", "fs.img"]),
                        ("debugfs", ["-R", b"cat /items/raw-\xff", "fs.img"]),
                        ("e2fsck", ["-fn", "fs.img"]),
                    ):
                        argv = ["rustbox", name] if mode == "subcommand" else [name]
                        exe = tools[name] if mode == "oracle" else local
                        p = subprocess.run([*argv, *args], executable=exe, cwd=root, env=env,
                                           stdin=subprocess.DEVNULL, capture_output=True, timeout=180)
                        if p.returncode:
                            raise ValueError(f"{cc}/{mode} {name} returned {p.returncode}: {p.stderr[:160]!r}")
                        result.append((p.stdout, p.stderr))
                    listing = result[1][0]
                    if (any(b"/" + n + b"/" not in listing for n in names if n != b"entry-077")
                            or b"/entry-077/" in listing or result[2][0] != payload):
                        raise ValueError("directory listing or raw-filename payload differs")
                    return result, digest(root / "fs.img")
                expected = exercise("oracle")
                for mode in ("applet", "subcommand"):
                    if exercise(mode) != expected:
                        raise ValueError(f"directory output or final filesystem differed for {size}/{cc}/{mode}")
                    records[f"{size}/{cc}/{mode}"] = dict(
                        image_sha256=expected[1], commands=[dict(stdout=sha256(a).hexdigest(), stderr=sha256(b).hexdigest())
                                                          for a, b in expected[0]])
    return dict(binary_sha256=digest(elf), driver_sha256=digest(Path(__file__)),
                canonical_sha256={cc: {n: digest(p) for n, p in v.items()} for cc, v in oracles.items()},
                comparisons=sum(len(r["commands"]) for r in records.values()), profiles=records)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("control", type=Path)
    choice = cli.add_mutually_exclusive_group(required=True)
    choice.add_argument("--control-elf", type=Path)
    choice.add_argument("--group", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    if args.group:
        elf = args.group / "linked/rustbox"
        inputs, _ = checked_executable(args.control, args.group / "selection.json", args.group / "verified.json", elf)
        names = {Path(key).name for key, row in inputs.items()
                 if "e2fs-dirent-tail" in row["pilot"].get("ffi_order", ())}
        if not {"libdebugfs_audit.a", "libe2fsck_audit.a"} <= names:
            raise ValueError("directory image checks require both selected directory walkers")
    else:
        elf = args.control_elf
        if digest(elf) != read(args.control)["binary"]["sha256"]:
            raise ValueError("unexpected baseline ELF")
    write_result(args.output, compare(elf))
