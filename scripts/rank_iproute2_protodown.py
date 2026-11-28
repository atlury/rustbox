#!/usr/bin/env python3
"""Replay protodown and shared FILE edits together on the selected IPRoute2 engine declarations."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path

from build_checked_errno import replay
from build_iproute2_group_route_tables import substitute
from cargo_source_parent import cargo_origin, direct_crate
from check_e2fsprogs_dirhash_arrays import source_list_digest
from direct_source_pair import direct_receipt
from verify_unused_type_rebase import digest, read


def rank(control, selection, stdio_ranking, jobs, *, cmsg=False):
    manifest, layouts, release = read(selection), read(stdio_ranking), read(control)
    if (jobs <= 0 or manifest["parent_link_sha256"] != digest(control)
            or layouts["compiler_selection_sha256"] != digest(selection)):
        raise ValueError("expected a FILE ranking on the requested selection")
    fields = {row["archive"]: row["repeated_pointer_fields"] for row in layouts["archives"]
              if Path(row["archive"]).parts[2] == "iproute2-7.3.0"}

    def one(key):
        previous = manifest["archives"].get(key, {}).get("pilot")
        owned = previous if previous and "group_helper_sha256" in previous else None
        parent = owned.get("route_declaration_parent") if owned else previous

        def apply(crate, sources):
            def fingerprint(changes):
                return source_list_digest({**sources, **{k: sha256(v).hexdigest() for k,v in changes.items()}})
            paired, before = substitute(crate, sources, parent)
            bounded, middle = substitute(crate, sources, parent, protodown=True)
            combined, after = substitute(crate, sources, parent, protodown=True, stdio=True)
            baseline, intermediate = fingerprint(paired), fingerprint(bounded)
            proto = middle["raw_pointer_types_removed"] - before["raw_pointer_types_removed"]
            layout = after["raw_pointer_types_removed"] - middle["raw_pointer_types_removed"]
            if ((owned and baseline != owned["candidate_sources_sha256"]) or proto != 8 or layout != fields[key]
                    or after["route_stdio"]["parent_sources_sha256"] != intermediate):
                raise ValueError(f"{key} differs from its selected inputs or ranked field count")
            result = dict(paired_sources_sha256=baseline, proto_sources_sha256=intermediate,
                          field_pointer_types=layout, protodown_pointer_types=proto)
            if cmsg:
                from bounded_cmsg_next import checked_oracle
                last = fingerprint(combined)
                combined, final = substitute(crate, sources, parent, protodown=True, stdio=True, cmsg=True)
                iterator = final["route_cmsg"]
                if (iterator["parent_sources_sha256"] != last or final["raw_pointer_types_removed"]
                        != after["raw_pointer_types_removed"] + iterator["raw_pointer_types_removed"]):
                    raise ValueError(f"ancillary-message savings differ from the compiler inputs in {key}")
                result.update(cmsg_pointer_types=iterator["raw_pointer_types_removed"],
                              pre_cmsg_sources_sha256=last, cmsg_oracle_sha256=checked_oracle(iterator)["report_sha256"])
            return combined, result

        if direct_crate(cargo_origin(release, key)) is not None:
            return key, direct_receipt(control, key, apply)
        return key, replay(control, key, transform=apply)

    with ThreadPoolExecutor(max_workers=jobs) as workers:
        engines = dict(workers.map(one, sorted(fields)))
    result = dict(compiler_selection_sha256=digest(selection), ranking_sha256=digest(stdio_ranking), engines=engines,
                field_pointer_types=sum(r["field_pointer_types"] for r in engines.values()),
                protodown_pointer_types=sum(r["protodown_pointer_types"] for r in engines.values()))
    if cmsg:
        result["cmsg_pointer_types"] = sum(r["cmsg_pointer_types"] for r in engines.values())
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "selection", "stdio_ranking"):
        cli.add_argument(name, type=Path)
    cli.add_argument("--jobs", type=int, default=2)
    cli.add_argument("--bounded-cmsg", action="store_true")
    args = cli.parse_args()
    print(json.dumps(rank(args.control, args.selection, args.stdio_ranking, args.jobs, cmsg=args.bounded_cmsg), sort_keys=True, indent=2))
