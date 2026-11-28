#!/usr/bin/env python3
"""Exercise fresh and resumed archive verification through the grouped build entry point."""
# SPDX-License-Identifier: 0BSD
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import batch_closed_inlines as batch
from build_private_c_helpers import SOURCE as PRIVATE
from build_unused_c_types import SELECTOR


class BatchReplay(TestCase):
    def exercise(self, scope, fresh_calls):
        key = "work/analysis/package/target/libtest.a"
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            control, ranking, output = (root / name for name in ("control", "rank", "result"))
            control.write_text(json.dumps(dict(binary=dict(sha256="elf"), source_library_sha256={key: "control"})))
            counts = {"pointer_types": 4}
            rank = dict(binary_sha256="elf", link_sha256=batch.digest(control), scanner_source_sha256=batch.digest(batch.SOURCE))
            if scope == "private-c":
                rank["private_c_helper_scanner_sha256"] = batch.digest(PRIVATE)
            elif scope == "unused-types":
                counts = {"raw_pointer_types_removed": 4, "compiler_selected_sources": 1}
                rank["scanner_sha256"] = batch.digest(SELECTOR)
            rank["archives"] = {key: counts}
            ranking.write_text(json.dumps(rank))
            folder = batch.archive_folder(output, key)
            archive = folder / Path(key).name
            calls = []

            def driver(args, **kwargs):
                replay = "--replay" in args
                calls.append("replay" if replay else "build")
                if not replay:
                    folder.mkdir()
                    archive.write_bytes(b"candidate")
                    row = dict(archive=key, control_binary_sha256="elf", control_sha256="control",
                               candidate_sha256=batch.digest(archive), raw_pointer_types_removed=4,
                               compiler_selected_sources=1)
                    if scope == "private-c":
                        row["private_c_helper_scanner_sha256"] = batch.digest(PRIVATE)
                    (folder / "pilot.json").write_text(json.dumps(row))
                return subprocess.CompletedProcess(args, 0)

            def run():
                return batch.run(control, ranking, output, [], 1, scalar_ffi=scope)

            with patch.object(batch.subprocess, "run", side_effect=driver):
                self.assertTrue(run())
                self.assertEqual(calls, fresh_calls)
                calls.clear()
                self.assertTrue(run())
                self.assertEqual(calls, ["replay"])
                archive.write_bytes(b"corrupt")
                self.assertFalse(run())
                errors = json.loads((output / "results.json").read_bytes())["errors"]
                self.assertIn("archive bytes", errors[key])

    def test_private_c(self):
        self.exercise("private-c", ["build"])

    def test_unused_types(self):
        self.exercise("unused-types", ["build"])

    def test_closed_inlines(self):
        self.exercise(False, ["build", "replay"])


if __name__ == "__main__":
    main()
