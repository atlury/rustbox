#!/usr/bin/env python3
"""Check multiplicity, foreign declarations and traversal ranking using two actual Rust syntax scanners."""
# SPDX-License-Identifier: GPL-3.0-or-later
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from audit_package_pointer_wave import profiles


from verify_package_pointer_wave import wave_inputs


class Wave(unittest.TestCase):
    def test_identical_and_changed_wave_slots(self):
        def item(k, before, after):
            return dict(pilot=dict(archive=k, control_sha256=before, candidate_sha256=after))
        originals = {"a": "orig-a", "b": "orig-b", "c": "orig-c"}
        selection = {"a": item("a", "orig-a", "new"), "b": item("b", "orig-b", "orig-b")}
        linked = {"a": selection["a"], "c": item("c", "orig-c", "unrelated")}
        self.assertEqual(wave_inputs(("a", "b"), originals, selection, linked), {"a": "new", "b": "orig-b"})
        for wrong in ({}, {"a": item("a", "old", "new")}, {"a": item("a", "orig-a", "another")}):
            with self.assertRaises(ValueError):
                wave_inputs(("a",), originals, selection, wrong)


    def test_boundaries_and_walks(self):
        src = b'''extern "C" { fn consume(p: *const u8); }
pub struct Node { next: *mut Node }
unsafe extern "C" fn at(p: *const u8) -> u8 { *p.offset(1) }
fn bounded(a: &[u8]) -> Option<&u8> { a.get(1) }
'''
        token = sha256(src).hexdigest()
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / token).write_bytes(src)
            report = profiles(d, {"archive-b": {"src/b.rs": token}, "archive-a": {"src/a.rs": token}})
        self.assertEqual(report["all"]["lexical_occurrences"], 6)
        self.assertEqual(report["all"]["contexts"]["foreign_declaration"]["const"], 2)
        self.assertEqual(report["all"]["contexts"]["field"]["mut"], 2)
        self.assertEqual(report["all"]["contexts"]["defined_signature"]["const"], 2)
        self.assertEqual(len(report["candidate_traversals"]), 1)
        walk = report["candidate_traversals"][0]
        self.assertEqual((walk["name"], walk["copies"], walk["unary_dereferences"], walk["offset_method_calls"]), ("at", 2, 1, 1))


if __name__ == "__main__":
    unittest.main()
