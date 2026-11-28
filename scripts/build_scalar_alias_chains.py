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
SHARED = "shared-layout-ffi"
STATICS = "foreign-pointer-statics"
SCANNERS = {NAME: "alias_chain_scanner_sha256", SHARED: "shared_layout_scanner_sha256", STATICS: "static_ffi_scanner_sha256"}
OPTIONS = {SHARED: "--shared-layouts", STATICS: "--statics"}
MARKERS = {SHARED: ".rustbox-shared-layout-ffi", STATICS: ".rustbox-foreign-pointer-statics"}


def receipt_scanner(row):
    found = [name for name, field in SCANNERS.items() if field in row]
    if len(found) > 1:
        raise ValueError("ambiguous FFI scanner receipt")
    return found[0] if found else None


def scanner_field(name):
    return SCANNERS[name]


def transform(crate, sources, scanner=None, *, name=NAME):
    edits, facts = substitute(crate, sources, scanner or syntax_tool(name), all_interfaces=True, statics=name == STATICS)
    facts[scanner_field(name)] = digest(ROOT / "tools/private-inlines/src/bin" / (name + ".rs"))
    return edits, facts


def trial(link, key, output=None, *, name=NAME):
    def apply(crate, sources):
        return transform(crate, sources, name=name)
    release = json.loads(link.read_bytes())
    direct = direct_crate(cargo_origin(release, key)) is not None
    if output is None:
        return direct_receipt(link, key, apply) if direct else replay(link, key, transform=apply)
    if direct:
        build_pair(link, output, key, Path(__file__).name, ["--direct", key, *([OPTIONS[name]] if name in OPTIONS else [])], apply)
    else:
        def prepare(crate):
            if any((crate / marker).exists() for marker in MARKERS.values()):
                raise ValueError("unexpected scanner selection marker")
            if name in MARKERS:
                (crate / MARKERS[name]).touch()
        stage_selected_archive(link, output, key, MARKER, Path(__file__).name, prepare_crate=prepare, linux_scratch=True)
        replay(link, key, output, transform=apply)
    return json.loads((output / "pilot.json").read_bytes())


def sweep(link, ranking, output, *, scanner_name=NAME):
    listed = json.loads(ranking.read_bytes())
    if (listed["link_sha256"] != digest(link)
            or listed[scanner_field(scanner_name)] != digest(ROOT / "tools/private-inlines/src/bin" / (scanner_name + ".rs"))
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
                sources = trial(link, key, name=scanner_name)
                if not dest.exists():
                    with TemporaryDirectory(dir=output) as tmp:
                        stage = Path(tmp) / "verified"
                        cold = trial(link, key, stage, name=scanner_name)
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
    mode = parser.add_mutually_exclusive_group()
    for option in OPTIONS.values():
        mode.add_argument(option, action="store_true")
    args = parser.parse_args()
    name = STATICS if args.statics else (SHARED if args.shared_layouts else NAME)
    if args.mounted:
        def mounted(crate, sources):
            found = [n for n, marker in MARKERS.items() if (crate / marker).is_file()]
            if len(found) > 1:
                raise ValueError("ambiguous scanner marker in compiler crate")
            return transform(crate, sources, name=found[0] if found else NAME)
        compile_mounted_sources(args.mounted, mounted, MARKER, allow_identical=True)
    elif args.direct:
        mounted_pair(Path("/trial/release.json"), Path("/trial/result"), args.direct,
                     lambda crate, sources: transform(crate, sources, name=name), allow_identical=True)
    elif args.link and args.ranking and args.output:
        sweep(args.link, args.ranking, args.output, scanner_name=name)
    elif args.link and args.archive:
        print(json.dumps(trial(args.link, args.archive, args.output, name=name), sort_keys=True))
    else:
        parser.error("supply --link and --archive")
