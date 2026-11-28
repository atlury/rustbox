#!/usr/bin/env python3
"""Find repeated translated C functions with raw-pointer types and pointer traversal syntax."""
# SPDX-License-Identifier: 0BSD
import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from qualify_unused_type_batch import inspect_selection
from verify_c_string_sources import syntax_tool


def rank(control, selection, jobs, limit):
    if jobs < 1 or limit < 1:
        raise ValueError("jobs and output limit must be positive")
    tool = syntax_tool("pointer-functions", rebuild=True)
    groups = {}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        uses = defaultdict(list)
        def collect(archive, module, checksum, source):
            if b'extern "C"' not in source or b"fn " not in source:
                return
            key = checksum.hex()
            if key not in uses:
                (folder / key).write_bytes(source)
            uses[key].append((str(archive), str(module)))

        census, pinned = inspect_selection(control, selection, collect)
        def inspect(keys):
            parsed = json.loads(subprocess.check_output([tool, folder], input=json.dumps(keys).encode()))
            if parsed.keys() != set(keys):
                raise ValueError("function scanner omitted a selected file")
            return parsed

        keys = sorted(uses)
        chunks = [keys[i:i+32] for i in range(0, len(keys), 32)]
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            for parsed in pool.map(inspect, chunks):
                for key, functions in parsed.items():
                    source = (folder / key).read_bytes()
                    if sha256(source).hexdigest() != key:
                        raise ValueError("staged compiler input changed")
                    locations = sorted(uses[key])
                    for name, start, end, pointers, derefs, offsets in functions:
                        if not 0 <= start < end <= len(source):
                            raise ValueError("invalid function range")
                        fingerprint = sha256(source[start:end]).hexdigest()
                        for archive, module in locations:
                            package = Path(archive).relative_to("work/analysis").parts[0]
                            identity = (package, name, fingerprint)
                            if identity not in groups:
                                groups[identity] = dict(package=package, name=name, function_sha256=fingerprint,
                                    pointer_types=pointers, dereferences=derefs, offset_method_calls=offsets,
                                    bytes=end-start, copies=0, example_archive=archive, example_module=module)
                            groups[identity]["copies"] += 1
    repeated = []
    for row in groups.values():
        if row["copies"] > 1 and row["dereferences"] and row["offset_method_calls"]:
            row["compiler_pointer_types"] = row["copies"] * row["pointer_types"]
            repeated.append(row)
    repeated.sort(key=lambda r: (-r["compiler_pointer_types"], r["bytes"], r["package"], r["name"], r["function_sha256"]))
    return dict(compiler_selection_sha256=pinned, parent_raw_pointer_types=census["counts"]["all"]["after"],
                compiler_control_sha256=digest(control), scanner_sha256=digest(ROOT / "tools/private-inlines/src/bin/pointer-functions.rs"),
                repeated_traversal_functions=len(repeated), compiler_pointer_types_in_repeated_traversals=sum(
                    r["compiler_pointer_types"] for r in repeated), largest=repeated[:limit],
                small_repeated=[r for r in repeated if r["bytes"] <= 4096][:limit])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("control", type=Path)
    cli.add_argument("selection", type=Path)
    cli.add_argument("--jobs", type=int, default=2)
    cli.add_argument("--limit", type=int, default=30)
    args = cli.parse_args()
    print(json.dumps(rank(args.control, args.selection, args.jobs, args.limit), indent=2, sort_keys=True))
