#!/usr/bin/env python3
"""Verify Coreutils and util-linux batch replacements against the actual production linker inputs."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from grouped_small_batches import BUILD, ROOT, batch_name, digest, link_input, read
from preview_cargo_multicall import linker_arguments
from qualify_iproute2_combined_names import write_result


def verify(control, schedule, link_log, jobs, output, *, installed=False):
    release = read(control)
    batches = read(schedule)
    if digest(control) != batches["control_sha256"]:
        raise ValueError("schedule belongs to a different compiler control")
    argv = linker_arguments(link_log)
    keys = [key for group in batches["cohorts"] for key in group if batch_name(key)]

    def check(key):
        source = ROOT / key
        sha = release["source_library_sha256"][key]
        row = dict(control_sha256=sha, candidate_sha256=sha)
        prepare, direct = link_input(key, row, source.parent, release, argv, control_hash=digest(control) if installed else None)
        with TemporaryDirectory() as tmp:
            stage = Path(tmp)
            (local,), changed, meta = prepare("parent", stage)
            slot = (ROOT if direct else BUILD) / local.relative_to(stage)
            if installed and not direct and (not local.is_symlink() or local.resolve(strict=True) != slot.resolve(strict=True)):
                raise ValueError("namespaced control input did not reuse its verified production slot")
            mapped = digest(local)
            occurrences = argv.count(str(slot))
            if (occurrences != (2 if batch_name(key) == "coreutils-small-01" else 1) or mapped != digest(slot) or changed != {local}
                    or meta["archive_sha256"] != sha):
                raise ValueError(f"batch did not reproduce its actual link input for {key}")
        print(f"{batch_name(key)} reproduced {occurrences} linker position(s)", flush=True)
        return key, dict(batch=batch_name(key), archive_sha256=sha, linker_path=str(slot),
                         linker_input_sha256=mapped, occurrences=occurrences, direct=bool(direct))

    with ThreadPoolExecutor(max_workers=jobs) as workers:
        results = dict(workers.map(check, keys))
    if not results or len({row["linker_path"] for row in results.values()}) != len(keys):
        raise ValueError("empty or overlapping batch linker slots")
    write_result(output, dict(control_sha256=digest(control), schedule_sha256=digest(schedule), archives=results))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("control","schedule","link_log","output"):
        cli.add_argument(arg, type=Path)
    cli.add_argument("--jobs", type=int, default=2)
    cli.add_argument("--installed", action="store_true", help="verify reuse of the previously reproduced namespace slots")
    args = cli.parse_args()
    verify(args.control,args.schedule,args.link_log,args.jobs,args.output,installed=args.installed)
