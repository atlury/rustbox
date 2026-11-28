#!/usr/bin/env python3
"""Compare cascade-cleaned E2fsprogs archives in the multicall link, including filesystem image bytes."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from hashlib import sha256
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from preview_cargo_multicall import preview_link
from preview_e2p_error_names import compare_public_commands, engine_inputs
from verify_unused_type_rebase import digest, read, write_result

UUID = "52555354-424f-4058-8000-000000000001"


def filesystem_images(elf):
    canonical = Path("/rustbox-e2fsprogs")
    env = dict(os.environ, LC_ALL="C", TZ="UTC", E2FSPROGS_FAKE_TIME="1700000000")
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        image = root / "volume.img"
        results = {}
        for kind in ("ext2", "ext3", "ext4"):
            alias = "mkfs." + kind
            (root / alias).symlink_to(elf)
            engines = {cc: [canonical / ("stage-" + cc) / "sbin" / alias] for cc in ("gcc", "clang-18")}
            engines.update(symlink=[root / alias], subcommand=[elf, "mke2fs", "-t", kind])
            expected = None
            for engine, command in engines.items():
                with image.open("wb") as stream:
                    stream.truncate(16 << 20)
                proc = subprocess.run([*command, "-q", "-F", "-b", "1024", "-U", UUID,
                                       "-E", "lazy_itable_init=0,lazy_journal_init=0,hash_seed=" + UUID,
                                       image], env=env, capture_output=True, timeout=120)
                observed = (proc.returncode, proc.stdout, proc.stderr, digest(image))
                if proc.returncode or (expected is not None and observed != expected):
                    raise ValueError(f"{kind} image differs for {engine}: {observed!r} versus {expected!r}")
                expected = observed
            results[kind] = dict(image_sha256=expected[3], stdout_sha256=sha256(expected[1]).hexdigest(),
                                 stderr_sha256=sha256(expected[2]).hexdigest(), comparisons=len(engines))
        return results


def qualify(control, log, ranking, directories, output):
    raw = control.read_bytes()
    release, ranks = read(control), read(ranking)
    if ranks["control_sha256"] != digest(control):
        raise ValueError("layout ranking belongs to another control")
    picked, folders = {}, {}
    for directory in directories:
        row = read(directory / "pilot.json")
        key = row["archive"]
        engine = Path(key).stem.removeprefix("lib").removesuffix("_audit")
        rank = ranks["archives"][key]
        if (Path(key).parts[2] != "e2fsprogs-1.47.4" or engine in picked
                or row["candidate_sources_sha256"] != rank["candidate_sources_sha256"]
                or row["parent_sources_sha256"] != rank["parent_sources_sha256"]
                or row["raw_pointer_types_removed"] != rank["combined_pointers"]
                or row["unused_after_foreign"]["raw_pointer_types_removed"] != rank["additional_layout_pointers"]
                or row["control_binary_sha256"] != release["binary"]["sha256"]):
            raise ValueError(f"wrong compiler inputs for {key}")
        picked[engine], folders[engine] = row, directory
    if "mke2fs" not in picked:
        raise ValueError("the filesystem image tests require a rebuilt mke2fs")
    def exercise(elf, stage):
        return dict(filesystems=filesystem_images(elf), commands=compare_public_commands(elf,stage,28),
                    ranking_sha256=digest(ranking), pilot_sha256={k:digest(p / "pilot.json") for k,p in folders.items()})
    preview_link(control, raw, log, output, engine_inputs(release, picked, folders), exercise)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path)
    for field in ("control","log","ranking","output"):
        parser.add_argument("--" + field, type=Path)
    parser.add_argument("--include", type=Path, action="append")
    args = parser.parse_args()
    if args.baseline and args.output:
        write_result(args.output, filesystem_images(args.baseline.resolve()))
    elif all((args.control,args.log,args.ranking,args.output,args.include)):
        qualify(args.control,args.log,args.ranking,args.include,args.output)
    else:
        parser.error("supply the complete compiler selection or --baseline ELF and --output")
