#!/usr/bin/env python3
"""A discarded section is eligible only under its exact archive and both absent symbol spellings."""
# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from private_export_groups import PACKAGE_ARCHIVES, PrivateGroups, private_namespace
from rank_discarded_c_exports import private_engine_exports


class QualifiedNamespace(unittest.TestCase):
    def setUp(self):
        self.package = "zstd-1.5.7"
        self.key = "work/analysis/zstd-1.5.7/crate/target/libzstd_1_5_7_normalized_audit.a"
        self.release = dict(zstd_namespaced_symbols=["internal"], source_library_sha256={self.key: "original"})
        self.parent = {"archives": {self.key: {"pilot": {"candidate_sha256": "candidate"}}}}
        self.candidate = {"archive_identifier_uses": 1, "unqualified_symbol_in_elf": False, "pointer_types": 2}

    def test_archive_and_spelling(self):
        names = [self.package]
        self.assertIsNone(private_namespace(self.release, self.key))
        self.assertIsNone(private_namespace(self.release, self.key.replace("_audit.a", ".o"), names))
        ns = private_namespace(self.release, self.key, names)
        self.assertEqual(ns, ("zstd", "zstd", "rustbox_zstd_private_", {"internal"}))

    def test_package_archive_scope_and_required_parent(self):
        production = (Path(__file__).resolve().parents[1] / "scripts/link_rustbox_multicall.py").read_text()
        for package, (family, archive) in PACKAGE_ARCHIVES.items():
            with self.subTest(package=package):
                key = f"work/analysis/{package}/target/{archive}"
                release = {family + "_namespaced_symbols": ["helper"], "source_library_sha256": {key: "control"}}
                ns = private_namespace(release, key, [package])
                self.assertIn(ns[2] + "{symbol}", production)
                self.assertIsNone(private_namespace(release, key + ".old", [package]))
                selected, inputs = {"archives": {}}, {key: "control"}
                groups = PrivateGroups(release, inputs, selected, set(), {key: {b"helper"}}, [package])
                self.assertFalse(groups.private)
                self.assertFalse(private_engine_exports({key: {"helper": self.candidate}}, selected,
                                                        release, inputs, set(), [package]))

    def test_live_and_mismatched_archives(self):
        for sha, live, expected in (("original", set(), False), ("candidate", {b"internal"}, False),
                                    ("candidate", {b"rustbox_zstd_private_internal"}, False), ("candidate", set(), True)):
            inputs = {self.key: sha}
            groups = PrivateGroups(self.release, inputs, self.parent, live, {self.key: {b"internal"}}, [self.package])
            self.assertEqual(self.key in groups.private, expected)
            isolated = private_engine_exports({self.key: {"internal": self.candidate}}, self.parent,
                                              self.release, inputs, live, [self.package])
            self.assertEqual(self.key in isolated, expected)

    def test_inventory_lineage_is_unambiguous(self):
        import package_private_exports as package
        from verify_unused_type_rebase import digest, write_result
        with TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "first", Path(tmp) / "second"
            for path, src in ((first, "old"), (second, "new")):
                write_result(path, {"archives": {self.key: {"archive_sha256": "same", "compiler_sources_sha256": src}}})
            with patch.object(package, "INVENTORY", first), patch.object(package, "ADDITIONAL_INVENTORIES", (second,)):
                self.assertEqual(package.measured_source("new", key=self.key, archive_hash="same")[2], digest(second))
                with self.assertRaises(ValueError):
                    package.measured_source("new", inventory_hash=digest(first))
                with self.assertRaises(ValueError):
                    package.measured_source("new", archive_hash="different")
                second.write_bytes(first.read_bytes())
                with self.assertRaises(ValueError):
                    package.measured_source("old")

    def test_linker_adjustment_is_bound_to_the_measured_candidate(self):
        import package_private_exports as package
        from verify_unused_type_rebase import digest, write_result
        with TemporaryDirectory() as temp:
            root = Path(temp)
            inventory, binary, original = (root / n for n in ("inventory", "candidate", "control"))
            binary.write_bytes(b"changed")
            original.write_bytes(b"original")
            approved = dict(archive_sha256="measured", compiler_sources_sha256="source", family="zstd",
                            functions={"internal": {}}, pointer_types=2)
            write_result(inventory, dict(archives={self.key: approved}))
            facts = dict(archive=self.key, inventory_sha256=digest(inventory), removed_functions=["internal"],
                         raw_pointer_types_removed=2)
            receipt = dict(ffi_passes={package.PASS: dict(before="source", facts=facts)},
                           ffi_parent={"candidate_sha256": "measured"},
                           candidate_sha256=digest(binary), control_sha256=digest(original))
            def symbols(path, residues, release, stage):
                return release["zstd_namespaced_symbols"]
            with patch.object(package, "INVENTORY", inventory):
                ns = package.qualified_namespace(self.release, self.key, receipt, symbols)
                self.assertEqual(ns(binary, [], self.release, root), [])
                self.assertEqual(ns(original, [], self.release, root), ["internal"])
                facts["removed_functions"].append("retained")
                with self.assertRaises(ValueError):
                    package.qualified_namespace(self.release, self.key, receipt, symbols)


if __name__ == "__main__":
    unittest.main()
