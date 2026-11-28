#!/usr/bin/env python3
"""Rank groups of private inline helpers with no incoming identifier references in a leaf module."""
# SPDX-License-Identifier: 0BSD
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from audit_linked_pointers import measure
from check_cargo_private_inlines import ROOT
from prune_private_inlines import POINTER


def rank(link, *, private_c=False, selection=None, probe_hidden=False):
    if probe_hidden and (private_c or not selection):
        raise ValueError("underscore diagnostic ranking requires a selected private-inline inventory")
    from probe_hidden_inlines import diagnostic_alias
    raw = link.read_bytes()
    scanner = "private-c-helpers" if private_c else "closed-inlines"
    needle = b'extern "C" fn' if private_c else b"#[inline]"
    target = ROOT / "work/analysis/syntax-tools-native"
    subprocess.run(["cargo","build","--locked","--offline","--release","--manifest-path",ROOT/"tools/private-inlines/Cargo.toml",
                    "--target-dir",target,"--bin",scanner],check=True)
    copies = defaultdict(Counter)
    by_archive = defaultdict(Counter)
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        def inspect(archive, module, checksum, data):
            if needle not in data:
                return
            name = checksum.hex() + ".rs"
            if name not in copies:
                (path / name).write_bytes(data)
            copies[name][str(archive)] += 1
        if selection is None:
            measure(json.loads(raw), inspect_module=inspect)
            identity = dict(binary_sha256=json.loads(raw)["binary"]["sha256"])
        else:
            from qualify_unused_type_batch import inspect_selection
            def compiler_input(archive, module, checksum, data):
                if archive.suffix == ".a":
                    inspect(archive, module, checksum, data)
            census, pinned = inspect_selection(link, selection, compiler_input)
            identity = dict(compiler_selection_sha256=pinned, parent_binary_sha256=census["parent_binary_sha256"],
                            selected_raw_pointer_types=census["counts"]["all"]["after"])
        result = subprocess.check_output([target/"release"/scanner,path], input=json.dumps(dict.fromkeys(copies)).encode())
        unique = Counter()
        for name, helpers in json.loads(result).items():
            data = (path / name).read_bytes()
            totals = Counter(files=1)
            for helper, ((start, end), referenced) in helpers.items():
                pointers = len(POINTER.findall(data[start:end]))
                totals.update(helpers=1, pointer_types=pointers)
                if probe_hidden and diagnostic_alias(data, helper, start, end, referenced):
                    totals.update(underscore_helpers=1, underscore_pointer_types=pointers)
                if referenced:
                    totals.update(referenced_helpers=1, referenced_pointer_types=pointers)
            if totals["pointer_types"]:
                unique.update(totals)
                for archive, count in copies[name].items():
                    by_archive[archive].update({k:v*count for k,v in totals.items()})
    if link.read_bytes() != raw:
        raise ValueError("release changed during candidate ranking")
    result = dict(link_sha256=sha256(raw).hexdigest(), **identity,
                unique_candidates=dict(unique), compiler_input_candidates=dict(sum(by_archive.values(),Counter())),
                archives=dict(sorted(by_archive.items(),key=lambda pair:(-pair[1]["pointer_types"],pair[0]))),
                scanner_source_sha256=sha256((ROOT / "tools/private-inlines/src/bin/closed-inlines.rs").read_bytes()).hexdigest())

    if probe_hidden:
        result["diagnostic_alias_source_sha256"] = sha256((ROOT / "scripts/probe_hidden_inlines.py").read_bytes()).hexdigest()
    if private_c:
        result["private_c_helper_scanner_sha256"] = sha256((ROOT / "tools/private-inlines/src/bin/private-c-helpers.rs").read_bytes()).hexdigest()
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("link",type=Path)
    p.add_argument("--selection", type=Path, help="scan private helper groups in the selected compiler inputs")
    p.add_argument("--probe-hidden", action="store_true", help="also count unique private underscore names eligible for a diagnostic rewrite")
    p.add_argument("--private-c", action="store_true", help="rank unannotated private C functions")
    args = p.parse_args()
    print(json.dumps(rank(args.link, private_c=args.private_c, selection=args.selection, probe_hidden=args.probe_hidden),indent=2))
