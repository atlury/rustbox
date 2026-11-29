#!/usr/bin/env python3
"""Exercise canonical batch reuse on the exact Linux ELF supplied by a grouped link."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from copy import deepcopy
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from grouped_small_batches import run_batches
from verify_unused_type_rebase import digest, read, write_result


def check(linked):
    binary = digest(linked / "rustbox")
    if binary != read(linked / "comparison.json")["candidate"]["sha256"]:
        raise ValueError("expected the linked candidate")
    results = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        root.chmod(0o755)
        elf = root / "rustbox"
        shutil.copy2(linked / "rustbox", elf)

        def run(name, cc, verified=None):
            folder = root / name
            folder.mkdir()
            return run_batches("coreutils-9.12", cc, elf, folder, ["true-false"], verified=verified)[1]

        for cc in ("gcc", "clang"):
            first = run(cc + "-fresh", cc)
            proof = dict(binary_sha256=binary, side="candidate", suites={"coreutils-" + cc: first})
            second = run(cc + "-match", cc, proof)
            assert second["reused_batches"] == ["true-false"] and second["batches"] == first["batches"]
            assert not list((root / (cc + "-match")).iterdir())
            old = deepcopy(proof)
            del old["suites"]["coreutils-" + cc]["batches"]["true-false"]["invocation_sha256"]
            third = run(cc + "-old", cc, old)
            assert third["reused_batches"] == [] and third["batches"] == first["batches"]
            assert (root / (cc + "-old/true-false.json")).is_file()
            try:
                run(cc + "-wrong", cc, dict(proof, binary_sha256="0" * 64))
            except ValueError:
                pass
            else:
                raise AssertionError("accepted another executable")
            row = first["batches"]["true-false"]
            results[cc] = dict(cases=row["passed"], fresh_runs=2, reused_runs=1,
                               invocation_sha256=row["invocation_sha256"], report_sha256=row["report_sha256"])
    return dict(elf_sha256=binary, compilers=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("linked", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    write_result(args.output, check(args.linked))
