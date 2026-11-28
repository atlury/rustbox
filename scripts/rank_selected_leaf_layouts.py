#!/usr/bin/env python3
"""Rank repeated C leaf structs that still occur in the selected Rust compiler inputs."""
# SPDX-License-Identifier: 0BSD
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from check_cargo_private_inlines import ROOT, digest
from qualify_unused_type_batch import inspect_selection
from rank_leaf_c_layouts import leaf_layouts


def select(counts):
    by_name = defaultdict(list)
    for (name, fingerprint, fields), copies in counts.items():
        by_name[name].append(dict(fingerprint=fingerprint, pointer_fields=fields, copies=copies))
    # A provider must be unambiguous within its archive. A variant in another
    # archive is independent because the two have separate crate namespaces.
    return {name: rows[0] for name, rows in sorted(by_name.items()) if len(rows) == 1 and rows[0]["copies"] > 1}


def rank(link, manifest):
    link_hash = digest(link)
    archives = defaultdict(Counter)
    cache = {}

    def collect(archive, module, checksum, data):
        if archive.suffix == ".a":
            if checksum not in cache:
                cache[checksum] = leaf_layouts(data)
            archives[str(archive)].update(cache[checksum])

    census, selection_hash = inspect_selection(link, manifest, collect)
    rows = {}
    for archive, counts in sorted(archives.items()):
        layouts = select(counts)
        if layouts:
            fields = sum(v["pointer_fields"] * (v["copies"] - 1) for v in layouts.values())
            rows[archive] = dict(layouts=layouts, repeated_pointer_fields=fields)
    if link_hash != digest(link):
        raise ValueError("compiler control changed during the leaf layout scan")
    return dict(compiler_selection_sha256=selection_hash, parent_binary_sha256=census["parent_binary_sha256"],
                link_report_sha256=link_hash, selected_raw_pointer_types=census["counts"]["all"]["after"],
                layout_source_sha256=digest(ROOT / "scripts/rank_leaf_c_layouts.py"),
                syntax_source_sha256=digest(ROOT / "tools/private-inlines/src/bin/leaf-layouts.rs"),
                archives=rows, repeated_pointer_fields=sum(row["repeated_pointer_fields"] for row in rows.values()))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("link", type=Path)
    p.add_argument("selection", type=Path)
    args = p.parse_args()
    print(json.dumps(rank(args.link, args.selection), indent=2, sort_keys=True))
