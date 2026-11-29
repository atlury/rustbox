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
    def test_identical_archive_preserves_an_accepted_bounded_walk(self):
        facts = {"helper_sha256": "h1", "raw_pointer_types_removed": 12}
        edge = {"before": "parent", "after": "bounded", "facts": facts}
        prior = {"ffi_passes": {"e2fs-acl-bytes": edge}}
        candidate = {"foreign_declaration_parent": {"closed_inline_parent": prior}}
        self.assertTrue(gate.preserves_traversals(prior, candidate))
        self.assertFalse(gate.preserves_traversals(prior, {"ffi_passes": {}}))
        other = {"ffi_passes": {"e2fs-acl-bytes": dict(edge, facts=dict(facts, helper_sha256="h2"))}}
        self.assertFalse(gate.preserves_traversals(prior, other))
        routing = {"route_prefix_match": {"helper_sha256": "matched"}}
        self.assertFalse(gate.preserves_traversals(routing, prior))
        self.assertTrue(gate.preserves_traversals(routing, {"ffi_parent": routing}))

    def test_retained_ranking_uses_the_full_source_parent_and_available_archive(self):
        with TemporaryDirectory() as tmp, patch.object(gate, "ROOT", Path(tmp).resolve()):
            root = gate.ROOT / "work/analysis"
            root.mkdir(parents=True)
            control, previous = root / "control", root / "selection"
            write_result(control, dict(source_library_sha256={"lib.a": "original"}))
            inventory = dict(control_sha256=digest(control), archives={"lib.a": "source"})
            write_result(previous, dict(parent_link_sha256=digest(control), archives={}))
            paths = []
            for name, source, checksum, count in (("eligible", "source", "original", 3),
                    ("weaker", "source", "original", 1), ("stale-source", "old", "original", 10),
                    ("other-binary", "source", "different", 12), ("missing-library", "source", "original", 14)):
                folder = root / name
                folder.mkdir()
                if name != "missing-library":
                    (folder / "lib.a").touch()
                path = folder / "pilot.json"
                write_result(path, dict(archive="lib.a", control_sha256="original", candidate_sha256=checksum,
                                        parent_sources_sha256=source, raw_pointer_types_removed=count, ranges={}))
                paths.append(path)
            for order in (paths, list(reversed(paths))):
                self.assertEqual(gate.retained_folders(control, previous, order, inventory), [root / "eligible"])
            staging = root / "batch/tmpab12cd34/archive"
            staging.mkdir(parents=True)
            row = read(root / "eligible/pilot.json")
            write_result(staging / "pilot.json", dict(row, raw_pointer_types_removed=row["raw_pointer_types_removed"] + 1))
            (staging / Path(row["archive"]).name).write_bytes(b"staged")
            missing = root / "moved/pilot.json"
            self.assertEqual(gate.retained_folders(control, previous, [*paths, staging / "pilot.json", missing], inventory),
                             [root / "eligible"])
            with self.assertRaisesRegex(ValueError, "compiler source inventory"):
                gate.retained_folders(control, previous, paths, dict(inventory, control_sha256="different"))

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
            stale = batch / "stale-stronger"
            stale.mkdir()
            wrong_parent = read(batch / "exact/pilot.json")
            wrong_parent.update(parent_sources_sha256="older modules", raw_pointer_types_removed=90)
            write_result(stale / "pilot.json", wrong_parent)
            def replay(control, changed, extra_foreign):
                self.assertEqual(changed, [old])
                self.assertEqual(extra_foreign, [batch / "exact"])
                return dict(counts={"all":{"after":95}}, archives={"a":entry,
                            "b":dict(directory="batch/exact", pilot=read(batch/"exact/pilot.json"))})
            with patch.object(gate, "compiler_parents", return_value={"b": "parent"}), patch.object(gate, "ROOT", root), patch.object(gate, "plan", replay):
                report = gate.recount(control, previous, [batch], root / "result")
                self.assertEqual(set(report["identical_replacements"]), {"b"})
                entry["pilot"] = {**base,"candidate_sha256":"different"}
                with self.assertRaisesRegex(ValueError, "pinned selection"):
                    gate.recount(control, previous, [batch], root / "bad")
                self.assertFalse((root / "bad").exists())

    def test_projected_receipt_binds_every_archive_to_the_tested_elf(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            control, previous, projection, tested_selection, tested, elf = [root / name for name in
                ("control", "previous", "projection", "tested-selection", "tested", "elf")]
            release = {"source_library_sha256":{"changed":"control", "identical":"same"}}
            write_result(control, release)
            tested_selection.write_bytes(b"tested selection")
            tested.write_bytes(b"tested evidence")
            elf.write_bytes(b"executable")
            changed = {"pilot":{"control_sha256":"control", "candidate_sha256":"new"}}
            identical = {"pilot":{"control_sha256":"same", "candidate_sha256":"same"}}
            selection = dict(counts={"all":{"after":50}}, archives={"changed":changed, "identical":identical})
            write_result(previous, selection)
            witness = dict(projected_control_sha256=digest(control), counts=selection["counts"],
                           candidate_binary_sha256=digest(elf), canonical_comparisons=3,
                           tested_control_sha256=digest(control), tested_selection_sha256=digest(tested_selection),
                           tested_link_evidence_sha256=digest(tested), rebuilt_archives=["changed"],
                           identical_foreign_archives=["identical"])
            write_result(projection, witness)
            with patch.object(gate, "checked_executable", return_value=({"changed":changed}, {"comparisons":3})):
                args = (control, previous, projection, control, tested_selection, tested, elf)
                self.assertEqual(gate.projected_commands(*args)["comparisons"], 3)
                identical["pilot"]["candidate_sha256"] = "foreign candidate"
                write_result(previous, selection)
                with self.assertRaisesRegex(ValueError, "physical link"):
                    gate.projected_commands(*args)


if __name__ == "__main__":
    unittest.main()
