#!/usr/bin/env python3
"""Share equivalent private C imports after resolving transitive C scalar typedefs."""
# SPDX-License-Identifier: 0BSD
import argparse
import fcntl
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from build_checked_errno import replay
from build_scalar_ffi import substitute
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from cargo_source_parent import cargo_origin, direct_crate
from check_cargo_private_inlines import ROOT, digest
from direct_source_pair import build_pair, direct_receipt, mounted_pair
from verify_c_string_sources import syntax_tool
from qualify_iproute2_combined_names import write_result

NAME = "scalar-alias-chains"
MARKER = ".rustbox-scalar-alias-chains"


def transform(crate, sources, scanner=None):
    edits, facts = substitute(crate, sources, scanner or syntax_tool(NAME), all_interfaces=True)
    facts["alias_chain_scanner_sha256"] = digest(ROOT / "tools/private-inlines/src/bin/scalar-alias-chains.rs")
    return edits, facts


def trial(link, key, output=None):
    release = json.loads(link.read_bytes())
    direct = direct_crate(cargo_origin(release, key)) is not None
    if output is None:
        return direct_receipt(link, key, transform) if direct else replay(link, key, transform=transform)
    if direct:
        build_pair(link, output, key, Path(__file__).name, ["--direct", key], transform)
    else:
        stage_selected_archive(link, output, key, MARKER, Path(__file__).name, linux_scratch=True)
        replay(link, key, output, transform=transform)
    return json.loads((output / "pilot.json").read_bytes())


def sweep(link, ranking, output):
    listed = json.loads(ranking.read_bytes())
    if (listed["link_sha256"] != digest(link)
            or listed["alias_chain_scanner_sha256"] != digest(ROOT / "tools/private-inlines/src/bin/scalar-alias-chains.rs")
            or listed["scanner_source_sha256"] != digest(ROOT / "tools/private-inlines/src/bin/scalar-ffi.rs")):
        raise ValueError("ranking belongs to a different release or scanner")
    output.mkdir(parents=True, exist_ok=True)
    with (output / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        summary = dict(ranking_sha256=digest(ranking), verified={}, skipped={}, failures={})
        for key, upper in sorted(listed["archives"].items(), key=lambda item: (-item[1], item[0])):
            name = Path(key).stem + "-" + sha256(key.encode()).hexdigest()[:12]
            dest = output / name
            try:
                sources = trial(link, key)
                if not dest.exists():
                    with TemporaryDirectory(dir=output) as tmp:
                        stage = Path(tmp) / "verified"
                        cold = trial(link, key, stage)
                        if {k:v for k,v in cold.items() if k != "candidate_sha256"} != sources:
                            raise ValueError("independent compiler selection differs from the cold build")
                        stage.rename(dest)
                saved = json.loads((dest / "pilot.json").read_bytes())
                if ({k:v for k,v in saved.items() if k != "candidate_sha256"} != sources
                        or digest(dest / Path(key).name) != saved["candidate_sha256"]
                        or not 0 < saved["raw_pointer_types_removed"] <= upper):
                    raise ValueError("saved archive differs from its compiler receipt or ranking")
                summary["verified"][key] = dict(directory=dest.resolve().relative_to(ROOT).as_posix(),
                    removed=saved["raw_pointer_types_removed"], identical=saved["candidate_sha256"] == saved["control_sha256"],
                    pilot_sha256=digest(dest / "pilot.json"))
            except (ValueError, OSError, subprocess.CalledProcessError) as error:
                if str(error) == "no repeated eligible libc interfaces in this crate":
                    summary["skipped"][key] = str(error)
                else:
                    summary["failures"][key] = str(error)
            write_result(output / "results.json", summary)
        if summary["failures"]:
            raise ValueError("some ranked archives failed verification; see results.json")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("link", "mounted", "output", "ranking"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--direct")
    parser.add_argument("--archive")
    args = parser.parse_args()
    if args.mounted:
        compile_mounted_sources(args.mounted, transform, MARKER, allow_identical=True)
    elif args.direct:
        mounted_pair(Path("/trial/release.json"), Path("/trial/result"), args.direct, transform, allow_identical=True)
    elif args.link and args.ranking and args.output:
        sweep(args.link, args.ranking, args.output)
    elif args.link and args.archive:
        print(json.dumps(trial(args.link, args.archive, args.output), sort_keys=True))
    else:
        parser.error("supply --link and --archive")
