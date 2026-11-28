#!/usr/bin/env python3
"""Measure compatible socket message and vector definitions in the exact compiler selection."""
# SPDX-License-Identifier: 0BSD
import argparse
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from qualify_unused_type_batch import inspect_selection
from share_socket_message_layouts import PINS, substitute
from verify_unused_type_rebase import digest, write_result


def rank(control, selection):
    archives = defaultdict(dict)
    result = {}
    with TemporaryDirectory() as tmp:
        base = Path(tmp)
        def folder(key):
            return base / sha256(key.encode()).hexdigest()

        def save(archive,module,checksum,data):
            name = str(module)
            key = str(archive)
            if archive.suffix != ".a" or (name != "lib.rs" and b"pub struct msghdr {" not in data and b"pub struct iovec {" not in data):
                return
            target = folder(key) / name
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(data)
            archives[key][name] = checksum.hex()
        manifest, pinned = inspect_selection(control,selection,save)
        for key,modules in sorted(archives.items()):
            if len(modules) < 2 or "lib.rs" not in modules:
                continue
            _, facts = substitute(folder(key),modules)
            if facts["raw_pointer_types_removed"]:
                result[key] = facts
    return dict(control_sha256=digest(control), selection_sha256=pinned, compiler_pointer_types=manifest["counts"]["all"]["after"],
                transformation_sha256=digest(Path(__file__).with_name("share_socket_message_layouts.py")),
                declaration_sha256=PINS, candidate_pointer_types_removed=sum(v["raw_pointer_types_removed"] for v in result.values()),
                archives=result)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("control","selection","output"):
        p.add_argument(arg,type=Path)
    a = p.parse_args()
    write_result(a.output,rank(a.control,a.selection))
