#!/usr/bin/env python3
"""Profile foreign declarations and candidate pointer walks in the exact archives of a planned applet batch."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from audit_linked_pointers import METRICS
from count_pointer_contexts import summarize
from package_pointer_batches import compiler_keys, package_groups
from qualify_unused_type_batch import inspect_selection
from verify_c_string_sources import census_scanners, syntax_tool
from verify_unused_type_rebase import ROOT, digest, read, write_result


def profiles(folder, modules):
    contexts = {}
    pointer_functions = {}
    scanners = {"pointer-contexts": contexts, "pointer-functions": pointer_functions}
    keys = sorted({key for files in modules.values() for key in files.values()})
    for name, target in scanners.items():
        tool = syntax_tool(name, rebuild=True)
        for start in range(0, len(keys), 32):
            batch = keys[start:start + 32]
            found = json.loads(subprocess.check_output([tool, folder], input=json.dumps(batch).encode()))
            if found.keys() != set(batch):
                raise ValueError(f"{name} missed compiler source inputs")
            target.update(found)
    lexical = {}
    functions = {}
    for token in keys:
        data = (folder / token).read_bytes()
        if sha256(data).hexdigest() != token:
            raise ValueError("package compiler source changed during the scan")
        lexical[token] = len(METRICS["raw_pointer_type_tokens"].findall(data))
        functions[token] = [(name, sha256(data[a:b]).hexdigest(), pointers, derefs, offsets)
                            for name, a, b, pointers, derefs, offsets in pointer_functions[token] if derefs and offsets]
    totals, per_archive, walks = Counter(), {}, {}
    for archive, files in sorted(modules.items()):
        freq = Counter(files.values())
        totals.update(freq)
        per_archive[archive] = summarize(freq, contexts, lexical)
        for module, token in sorted(files.items()):
            for name, body, pointers, derefs, offsets in functions[token]:
                row = walks.setdefault(body, dict(name=name, body_sha256=body, pointer_types=pointers,
                    unary_dereferences=derefs, offset_method_calls=offsets, copies=0,
                    example_archive=archive, example_module=module))
                row["copies"] += 1
    ranked = sorted(walks.values(), key=lambda r: (-r["offset_method_calls"] * r["copies"],
                    -r["unary_dereferences"] * r["copies"], r["body_sha256"]))
    return dict(all=summarize(totals, contexts, lexical), archives=per_archive, candidate_traversals=ranked)


def audit(control, selection, queue, index):
    waves = read(queue)
    if waves != package_groups() or not 1 <= index <= len(waves):
        raise ValueError("expected a valid batch from the current public applet inventory")
    group = waves[index - 1]
    keys = set(compiler_keys(control, group))
    modules = defaultdict(dict)
    with TemporaryDirectory() as tmp, census_scanners():
        folder = Path(tmp)
        def collect(archive, module, checksum, source):
            key, path = str(archive), str(module)
            if key not in keys:
                return
            if path in modules[key] or sha256(source).digest() != checksum:
                raise ValueError(f"duplicate or changed input {archive}/{module}")
            token = checksum.hex()
            modules[key][path] = token
            if not (folder / token).exists():
                (folder / token).write_bytes(source)
        manifest, pinned = inspect_selection(control, selection, collect)
        if modules.keys() != keys:
            raise ValueError("source census did not visit every compiler archive in the public wave")
        report = profiles(folder, modules)
    return dict(queue_sha256=digest(queue), wave=index, group=group, compiler_selection_sha256=pinned,
                compiler_control_sha256=digest(control), all_499_occurrences=manifest["counts"]["all"]["after"],
                scanner_sha256={n: digest(ROOT / f"tools/private-inlines/src/bin/{n}.rs")
                                for n in ("pointer-contexts", "pointer-functions")}, **report)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for n in ("control", "selection", "queue", "output"):
        cli.add_argument(n, type=Path)
    cli.add_argument("--wave", type=int, required=True)
    a = cli.parse_args()
    write_result(a.output, audit(a.control, a.selection, a.queue, a.wave))
