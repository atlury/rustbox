#!/usr/bin/env python3
"""Compare E2fsprogs filesystem-report and read-only block scans on regular files."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from qualify_projected_archives import checked_executable
from verify_unused_type_rebase import ROOT, digest, read, write_result

PACKAGE = "e2fsprogs-1.47.4"
PROGRAMS = {"badblocks":"sbin/badblocks", "e2freefrag":"usr/sbin/e2freefrag",
            "e4defrag":"usr/sbin/e4defrag", "mke2fs":"sbin/mke2fs"}
# e4defrag -c checks the filesystem hosting the regular file. No defragmentation is requested.
CASES = {
    "e4defrag": [(["-c", "missing"], None), (["-c", "fs.img"], None)],
    "e2freefrag": [(["fs.img"], 0), (["-c", "64", "fs.img"], 0), (["-c", "3", "fs.img"], None),
                   (["small"], None), (["missing"], None)],
    "badblocks": [(["-b", "1024", "small", "7", "0"], 0), (["-b", "4096", "small", "3", "1"], 0),
                  (["-i", "skip.txt", "-o", "found.txt", "small", "15", "0"], 0),
                  (["small", "1", "8"], None), (["missing"], None)],
}


def oracle(cc):
    inventory = ROOT / "work/analysis" / PACKAGE / "oracle" / (cc + "-installed-metadata.json")
    pin = read(ROOT/"evidence"/(PACKAGE+"-oracle.json"))["installed"][cc]["metadata_sha256"]
    if digest(inventory) != pin:
        raise ValueError(f"canonical {cc} E2fsprogs manifest changed")
    paths = {row["path"]:row["sha256"] for row in read(inventory)["records"] if row["kind"] == "elf"}
    root = Path("/rustbox-e2fsprogs") / ("stage-" + cc)
    result = {}
    for program, relative in PROGRAMS.items():
        target = root/relative
        if digest(target) != paths[relative]:
            raise ValueError(f"canonical {cc} executable changed for {program}")
        result[program] = target
    return result


def compare(binary):
    binary = binary.resolve()
    reports, oracle_hashes = {}, {}
    with TemporaryDirectory() as temp:
        wd = Path(temp)
        env = dict(PATH="/usr/bin:/bin", LC_ALL="C", TZ="UTC", HOME=temp, E2FSPROGS_FAKE_TIME="1700000000")
        image = wd/"fs.img"
        with image.open("wb") as fd:
            fd.truncate(8 * 1024 * 1024)
        formatter = oracle("gcc")["mke2fs"]
        subprocess.run([formatter, "-q", "-F", "-t", "ext2", "-b", "1024", "-I", "128",
                        "-U", "00000000-0000-4000-8000-000000000001",
                        "-E", "hash_seed=00000000-0000-4000-8000-000000000002", "fs.img"],
                       cwd=wd, env=env, check=True, capture_output=True, timeout=60)
        (wd/"small").write_bytes(bytes(range(256)) * 64)
        (wd/"skip.txt").write_bytes(b"2\n5\n")
        inputs = {name:digest(wd/name) for name in ("fs.img", "small", "skip.txt")}
        initial = set(wd.iterdir())
        for cc in ("gcc", "clang-18"):
            programs = oracle(cc)
            oracle_hashes[cc] = {name:digest(p) for name,p in programs.items()}
            for name, cases in CASES.items():
                for i, (args, status) in enumerate(cases):
                    def run(exe, argv):
                        result = subprocess.run(argv, executable=exe, cwd=wd, env=env, stdin=subprocess.DEVNULL,
                                                capture_output=True, timeout=60)
                        output = wd/"found.txt"
                        found = output.read_bytes() if output.is_file() else None
                        if output.exists():
                            output.unlink()
                        if set(wd.iterdir()) != initial or any(digest(wd/k) != v for k,v in inputs.items()):
                            raise ValueError(f"input or directory changed during {name} {args}")
                        return result.returncode, result.stdout, result.stderr, found

                    ref = run(programs[name], [name, *args])
                    if ref[0] < 0 or (status is not None and ref[0] != status):
                        raise ValueError(f"canonical {cc} {name} {args}: {ref[:3]!r}")
                    if name == "e2freefrag" and status == 0 and b"Free blocks" not in ref[1]:
                        raise ValueError(f"canonical report missing block accounting: {ref[1]!r}")
                    if name == "badblocks" and "-o" in args and ref[3] != b"":
                        raise ValueError(f"unexpected canonical bad-block file: {ref[3]!r}")
                    for mode, argv in (("applet", [name,*args]), ("subcommand", ["rustbox",name,*args])):
                        actual = run(binary,argv)
                        if actual != ref:
                            raise ValueError(f"{cc} {mode} {name} {args}: expected {ref!r}, observed {actual!r}")
                        reports[f"{cc}/{name}/{mode}/{i}"] = dict(status=ref[0], stdout=sha256(ref[1]).hexdigest(),
                               stderr=sha256(ref[2]).hexdigest(), output=None if ref[3] is None else sha256(ref[3]).hexdigest())
    return dict(binary_sha256=digest(binary), canonical_sha256=oracle_hashes, fixture_sha256=inputs,
                driver_sha256=digest(Path(__file__)), comparisons=len(reports), cases=reports)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("control",type=Path)
    target = cli.add_mutually_exclusive_group(required=True)
    target.add_argument("--group",type=Path)
    target.add_argument("--control-elf",type=Path)
    cli.add_argument("output",type=Path)
    a = cli.parse_args()
    if a.group:
        elf = a.group/"linked/rustbox"
        selected, commands = checked_executable(a.control,a.group/"selection.json",a.group/"verified.json",elf)
        expected = set(CASES)
        covered = {v["pilot"]["private_engine_exports"]["engine"] for v in selected.values() if "private_engine_exports" in v["pilot"]}
        if expected != covered:
            raise ValueError("filesystem tests require all three production archive replacements")
    else:
        elf = a.control_elf
        if digest(elf) != read(a.control)["binary"]["sha256"]:
            raise ValueError("incorrect baseline executable")
    write_result(a.output, compare(elf))
