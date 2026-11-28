#!/usr/bin/env python3
"""Bind FFI reductions to every archive in a pre-existing selection, including untouched inputs."""
# SPDX-License-Identifier: 0BSD
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import recount_identical_ffi as gate
from verify_unused_type_rebase import digest, read, write_result


class Recount(unittest.TestCase):
    def test_rejects_different_bytes_and_changed_untouched_receipt(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            control, previous = root / "control", root / "selection"
            write_result(control, dict(binary={"sha256":"elf"}, source_library_sha256={"a":"original", "b":"stable"}))
            base = dict(archive="a", control_sha256="original", candidate_sha256="tested",
                        parent_sources_sha256="parent", raw_pointer_types_removed=10)
            old = root / "old"
            old.mkdir()
            write_result(old / "pilot.json", base)
            entry = dict(directory="old", pilot=base)
            write_result(previous, dict(parent_link_sha256=digest(control), parent_binary_sha256="elf",
                                        archives={"a":entry}, counts={"all":{"after":100}}))
            batch = root / "batch"
            for name, key, sha in [("wrong","a","original"),("exact","b","stable")]:
                folder = batch / name
                folder.mkdir(parents=True)
                write_result(folder / "pilot.json", {**base, "archive":key, "control_sha256":sha, "candidate_sha256":sha,
                                                     "alias_chain_scanner_sha256":"scanner", "raw_pointer_types_removed":5})
            def replay(control, changed, extra_foreign):
                self.assertEqual(changed, [old])
                self.assertEqual(extra_foreign, [batch / "exact"])
                return dict(counts={"all":{"after":95}}, archives={"a":entry,
                            "b":dict(directory="batch/exact", pilot=read(batch/"exact/pilot.json"))})
            with patch.object(gate, "ROOT", root), patch.object(gate, "plan", replay):
                report = gate.recount(control, previous, [batch], root / "result")
                self.assertEqual(set(report["identical_replacements"]), {"b"})
                entry["pilot"] = {**base,"candidate_sha256":"different"}
                with self.assertRaisesRegex(ValueError, "pinned selection"):
                    gate.recount(control, previous, [batch], root / "bad")
                self.assertFalse((root / "bad").exists())


if __name__ == "__main__":
    unittest.main()
