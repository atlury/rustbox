#!/usr/bin/env python3
"""Find the exact IPRoute2 prefix matcher on a pinned multicall compiler selection."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import lru_cache
import json
import subprocess
import sys
from pathlib import Path

from iproute2_prefix_match import ORIGINAL, rewrite
from check_cargo_private_inlines import digest
from qualify_unused_type_batch import inspect_selection
from verify_c_string_sources import census_scanners


def rank(control, selection):
    archives = {}

    @lru_cache(maxsize=32)
    def applicable(data):
        return rewrite(data) is not None

    def collect(archive, module, checksum, source):
        if Path(archive).parts[2] != "iproute2-7.3.0" or not str(module).endswith("/lib/utils.rs"):
            return
        if applicable(source):
            if str(archive) in archives:
                raise ValueError("duplicate prefix matcher in one archive")
            archives[str(archive)] = dict(module=str(module), source_sha256=checksum.hex(), gain=6)

    with census_scanners():
        report, pinned = inspect_selection(control, selection, collect)
    return dict(archives=archives, original_sha256=ORIGINAL, selection_sha256=pinned,
                parent_occurrences=report["counts"]["all"]["after"])


def qualify_batch(control, selection, ranking, output, jobs=1, *, prepare_only=False, engines=None):
    from qualify_iproute2_group_route_tables import qualify
    from promote_owned_route_engines import extends_owned_tables
    from link_rustbox_multicall import IPROUTE2_PROGRAMS

    sources = json.loads(selection.read_bytes())
    if ranking["selection_sha256"] != digest(selection) or sources["parent_link_sha256"] != digest(control):
        raise ValueError("prefix ranking belongs to another source selection")
    if ranking["original_sha256"] != ORIGINAL:
        raise ValueError("prefix matcher fingerprint changed")
    output.mkdir(parents=True, exist_ok=True)
    flags = dict(protodown="protodown_helper_sha256", stdio="route_stdio", cmsg="route_cmsg",
                 closed="route_closed_inlines", attr_readers="route_attr_readers",
                 unused_layouts="route_unused_layouts", socket_layouts="route_socket_layouts",
                 private_exports="route_private_exports", foreign="route_foreign_declarations")
    keys = sorted(ranking["archives"], key=lambda k: (Path(k).name != "libip_audit.a", k))
    if engines is not None:
        names = {f"lib{n}_audit.a" for n in engines}
        keys = [k for k in keys if Path(k).name in names]
        if not keys or len(keys) != len(engines):
            raise ValueError("requested engines must be distinct members of the pinned ranking")
    if prepare_only:
        # Start with the other retained matcher, then the engines that gain owned tables.
        keys.sort(key=lambda k: (Path(k).name != "libss_audit.a",
                                 "group_helper_sha256" in sources["archives"].get(k, {}).get("pilot", {})))
    def check_engine(key):
        name, = (n for n in IPROUTE2_PROGRAMS if Path(key).name == f"lib{n}_audit.a")
        prior = sources["archives"].get(key, {}).get("pilot", {})
        inherited = {flag: field in prior for flag, field in flags.items()}
        proof = qualify(control, name, output, selection, prefix_match=True, reuse_diagnostics=True,
                        prepare_only=prepare_only, **inherited)
        if proof is None:
            return "already in progress"
        receipt = proof["archive"]
        if receipt["archive"] != key or receipt["route_prefix_match"]["raw_pointer_types_removed"] != ranking["archives"][key]["gain"]:
            raise ValueError(f"{name} archive differs from the source ranking")
        if "group_helper_sha256" in prior and not extends_owned_tables(receipt, prior):
            raise ValueError(f"{name} archive lost a prior routing change")
        return "prepared" if prepare_only else "qualified"

    failures = []
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        pending = {pool.submit(check_engine, key): key for key in keys}
        for completed in as_completed(pending):
            name = Path(pending[completed]).name
            try:
                status = completed.result()
            except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
                failures.append(f"{name}: {error}")
                print(f"failed {name}: {error}", file=sys.stderr, flush=True)
            else:
                print(f"{status} {name}", flush=True)
    if failures:
        raise RuntimeError("\n".join(failures))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("control", type=Path)
    cli.add_argument("selection", type=Path)
    cli.add_argument("--build-ranked", type=Path, help="qualify a saved ranking from this selection")
    cli.add_argument("--output", type=Path, help="resumable per-engine build and comparison directory")
    cli.add_argument("--jobs", type=int, default=1, help="independent engine builds within the combined batch")
    cli.add_argument("--prepare-only", action="store_true",
                     help="build and replay available archives while the qualification runner checks commands")
    cli.add_argument("--engines", nargs="+", help="assign these ranked engines to this worker")
    args = cli.parse_args()
    if args.jobs < 1:
        cli.error("--jobs must be positive")
    if bool(args.build_ranked) != bool(args.output):
        cli.error("--build-ranked and --output are required together")
    if (args.prepare_only or args.engines) and not args.build_ranked:
        cli.error("--prepare-only and --engines require --build-ranked")
    if args.build_ranked:
        qualify_batch(args.control, args.selection, json.loads(args.build_ranked.read_bytes()), args.output, args.jobs,
                      prepare_only=args.prepare_only, engines=args.engines)
    else:
        print(json.dumps(rank(args.control, args.selection), indent=2, sort_keys=True))
