#!/usr/bin/env python3
"""Store changes to a compiler selection and restore the exact complete manifest."""
# SPDX-License-Identifier: 0BSD
import argparse
from hashlib import sha256
import json
from pathlib import Path

from qualify_iproute2_combined_names import write_result


def checksum(data):
    return sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def expand(parent_bytes, delta):
    if checksum(parent_bytes) != delta["previous_selection_sha256"]:
        raise ValueError("unexpected previous compiler selection")
    parent = json.loads(parent_bytes)
    archives = {**parent["archives"], **delta["replacements"]}
    selected = {**parent, "archives": archives, "counts": delta["counts"]}
    if checksum(encoded(selected)) != delta["selection_sha256"]:
        raise ValueError("reconstructed manifest differs from the complete source census")
    return selected


def pack(parent_bytes, selected_bytes):
    parent, selected = json.loads(parent_bytes), json.loads(selected_bytes)
    replacements = {k: v for k, v in selected["archives"].items() if parent["archives"].get(k) != v}
    delta = dict(previous_selection_sha256=checksum(parent_bytes), selection_sha256=checksum(selected_bytes),
                 counts=selected["counts"], replacements=replacements)
    expand(parent_bytes, delta)
    return delta


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("pack", "expand"))
    for name in ("previous", "input", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    if args.output.resolve() in (args.input.resolve(), args.previous.resolve()):
        parser.error("output must be separate from both inputs")
    raw = args.previous.read_bytes()
    data = args.input.read_bytes()
    write_result(args.output, pack(raw, data) if args.mode == "pack" else expand(raw, json.loads(data)))
