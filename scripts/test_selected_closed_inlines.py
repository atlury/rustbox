#!/usr/bin/env python3
"""Check the selected-source diagnostic overlay, closure and replay against real rustc."""
# SPDX-License-Identifier: 0BSD
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import subprocess
from unittest.mock import patch

from build_closed_inlines import direct_sites
from build_selected_closed_inlines import recorded, transform
from qualify_ffi_cohort import remaining_passes
from check_e2fsprogs_dirhash_arrays import source_list_digest


class SelectedClosedInlines(unittest.TestCase):
    def test_collect_and_replay_on_shifted_source(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib = root / "lib.rs"
            module = root / "fixture.rs"
            lib.write_bytes(b"mod fixture; pub use fixture::entry;\n")
            original = b"""#[inline] fn dead_leaf(p: *const u8) -> *const u8 { p }
#[inline] fn dead_entry(p: *const u8) -> *const u8 { dead_leaf(p) }
#[inline] fn live_leaf(p: *const u8) -> *const u8 { p }
pub fn entry(p: *const u8) -> *const u8 { live_leaf(p) }
"""
            # A prior edit changes every diagnostic byte offset. Its one removed
            # pointer type is part of the final original-to-candidate census.
            original = b"type Old = *const u8;\n" + original
            module.write_bytes(original)
            selected = b"// selected source\n" + original.split(b"\n", 1)[1]
            hashes = {p.name: sha256(p.read_bytes()).hexdigest() for p in (module, lib)}
            parent = dict(candidate_sources_sha256=source_list_digest(
                {**hashes, module.name: sha256(selected).hexdigest()}), raw_pointer_types_removed=1)
            def diagnose(crate, sources):
                self.assertEqual(module.read_bytes(), selected)
                return direct_sites(crate, sources, ["rustc", "--crate-type", "lib"], root)
            with patch("build_selected_closed_inlines.replay_selected_modules", return_value={module.name: selected}):
                edits, proof = transform(root, hashes, parent, diagnose)
                self.assertEqual(5, proof["raw_pointer_types_removed"])
                self.assertEqual(["b"], remaining_passes({"closed_inline_parent": {"ffi_order": ["a"]}}, ["a", "b"]))
                self.assertEqual({"dead_leaf", "dead_entry"}, set(proof["selected_closed_inlines"]["dead_sites"][module.name]))
                self.assertIn(b"live_leaf(p)", edits[module.name])
                self.assertNotIn(b"dead_leaf", edits[module.name])
                self.assertEqual(original, module.read_bytes())
                self.assertEqual((edits, proof), recorded(proof)(root, hashes))
                main = root / "main.rs"
                main.write_text("mod fixture; fn main() { for x in 0..=255u8 { let p = &x as *const u8; "
                                "assert_eq!(fixture::entry(p), p); } }")
                for source in (selected, edits[module.name]):
                    module.write_bytes(source)
                    subprocess.run(["rustc", "-O", "-Awarnings", main, "-o", root / "check"], check=True)
                    subprocess.run([root / "check"], check=True)
                module.write_bytes(original)
                def fail(crate, sources):
                    raise RuntimeError("fixture diagnostic error")
                with self.assertRaisesRegex(RuntimeError, "fixture diagnostic error"):
                    transform(root, hashes, parent, fail)
                self.assertEqual(original, module.read_bytes())
                wrong = {**parent, "candidate_sources_sha256": "0" * 64}
                with self.assertRaisesRegex(ValueError, "diagnostic compiler sources"):
                    transform(root, hashes, wrong, diagnose)
                self.assertEqual(original, module.read_bytes())


if __name__ == "__main__":
    unittest.main()
