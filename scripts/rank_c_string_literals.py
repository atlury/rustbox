#!/usr/bin/env python3
"""Find parsed, byte-preserving Rust C-string conversions across compiler-selected multicall inputs."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from audit_linked_pointers import measure
from check_cargo_private_inlines import ROOT


def rank(link, tool, *, lengths=False, selection=None):
    raw = link.read_bytes()
    uses = defaultdict(Counter)
    with TemporaryDirectory() as temp:
        scratch = Path(temp)
        def collect(archive, module, digest, data):
            if b"c_char" not in data or b"*const u8" not in data:
                return
            if (b"fn strlen(" if lengths else b'\\0"') not in data:
                return
            name = digest.hex() + ".rs"
            if name not in uses:
                (scratch / name).write_bytes(data)
            uses[name][str(archive)] += 1
        if selection is None:
            inventory = measure(json.loads(raw), inspect_module=collect)
            metadata = dict(binary_sha256=inventory["binary_sha256"])
        else:
            from qualify_unused_type_batch import plan
            manifest = selection.read_bytes()
            selected = json.loads(manifest)
            if selected["parent_link_sha256"] != sha256(raw).hexdigest():
                raise ValueError("literal scan needs a selection from the requested compiler control")
            changed, identical = [], []
            for item in selected["archives"].values():
                row = item["pilot"]
                destination = identical if row["candidate_sha256"] == row["control_sha256"] else changed
                destination.append(ROOT / item["directory"])
            def archive_module(archive, module, checksum, data):
                if Path(archive).suffix == ".a":
                    collect(archive, module, checksum, data)
            rebuilt = plan(link, changed, extra_foreign=identical, inspect_candidate=archive_module)
            if rebuilt != selected or selection.read_bytes() != manifest:
                raise ValueError("replayed compiler sources differ from the selected census")
            metadata = dict(parent_binary_sha256=rebuilt["parent_binary_sha256"],
                            compiler_selection_sha256=sha256(manifest).hexdigest(),
                            selected_raw_pointer_types=rebuilt["counts"]["all"]["after"])
        parsed = subprocess.check_output([tool, scratch], input=json.dumps(sorted(uses)).encode())
    counts = Counter()
    unique = 0
    for name, edits in json.loads(parsed).items():
        unique += len(edits)
        for archive, copies in uses[name].items():
            counts[archive] += len(edits) * copies
    if raw != link.read_bytes():
        raise ValueError("release changed during the scan")
    syntax = "literal-lengths" if lengths else "c-string-literals"
    return dict(**metadata, link_report_sha256=sha256(raw).hexdigest(),
                syntax_source_sha256=sha256((ROOT / "tools/private-inlines/src/bin" / (syntax + ".rs")).read_bytes()).hexdigest(),
                unique_source_conversions=unique, compiler_input_conversions=sum(counts.values()),
                archives=dict(sorted(counts.items())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("link", type=Path)
    parser.add_argument("--selection", type=Path, help="scan the current selected archive sources after replaying their reductions")
    parser.add_argument("--lengths", action="store_true", help="rank direct libc strlen calls on byte literals")
    args = parser.parse_args()
    syntax = "literal-lengths" if args.lengths else "c-string-literals"
    target = ROOT / "work/analysis/syntax-tools-native"
    subprocess.run(["cargo", "build", "--locked", "--offline", "--release", "--manifest-path",
                    ROOT / "tools/private-inlines/Cargo.toml", "--bin", syntax, "--target-dir", target], check=True)
    print(json.dumps(rank(args.link, target / "release" / syntax, lengths=args.lengths, selection=args.selection), indent=2, sort_keys=True))
