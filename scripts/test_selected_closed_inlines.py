#!/usr/bin/env python3
"""Check the selected-source diagnostic overlay, closure and replay against real rustc."""
# SPDX-License-Identifier: 0BSD
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from importlib.util import find_spec
import subprocess
from unittest.mock import patch

from build_closed_inlines import compiler_sites, direct_sites
from build_selected_closed_inlines import recorded, transform
from qualify_ffi_cohort import remaining_passes
from check_e2fsprogs_dirhash_arrays import source_list_digest


class SelectedClosedInlines(unittest.TestCase):
    @unittest.skipUnless(find_spec("tomllib"), "the Cargo pilot requires Python 3.11 or newer")
    def test_cargo_metadata_matches_codegen(self):
        # The check profile must still receive release cfgs, feature flags, and
        # command-line force-warn, including on crates that suppress dead_code.
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib = root / "lib.rs"
            lib.write_text("#![allow(dead_code)]\n#[cfg(not(debug_assertions))] fn release_only() {}\n"
                           "#[cfg(debug_assertions)] fn debug_only() {}\n"
                           "#[cfg(feature=\"f\")] fn enabled_feature() {}\n"
                           "#[cfg(not(feature=\"f\"))] fn disabled_feature() {}\n")
            (root / "Cargo.toml").write_text('[package]\nname="dead_site_fixture"\nversion="0.1.0"\nedition="2021"\n'
                '[lib]\npath="lib.rs"\ncrate-type=["staticlib"]\n[features]\ndefault=["f"]\nf=[]\n')
            channel = subprocess.check_output(["rustup", "show", "active-toolchain"], cwd=root, text=True).split()[0]
            (root / "rust-toolchain.toml").write_text(f'[toolchain]\nchannel="{channel}"\n')
            subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=root, check=True)
            sources = {"lib.rs": sha256(lib.read_bytes()).hexdigest()}
            codegen = compiler_sites(root, sources, root / "codegen")
            metadata = compiler_sites(root, sources, root / "check", metadata_only=True)
            self.assertEqual(codegen, metadata)
            self.assertEqual({"release_only", "enabled_feature"}, set(metadata["lib.rs"]))

    def test_hidden_names_use_the_original_bytes_for_the_candidate(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib = root / "lib.rs"
            lib.write_bytes(b"mod fixture; pub use fixture::live;\n")
            mod = root / "fixture.rs"
            original = b"""#[inline]
unsafe extern "C" fn __quiet(p: *const u8) -> *const u8 { p }
#[inline]
unsafe extern "C" fn __through_caller(p: *const u8) -> *const u8 { p }
#[inline]
unsafe extern "C" fn __in_literal(p: *const u8) -> *const u8 { p }
// q_reserved
#[inline]
unsafe extern "C" fn __reserved(p: *const u8) -> *const u8 { p }
pub unsafe fn live(p: *const u8) -> *const u8 {
    let _ = "__in_literal";
    __through_caller(p)
}
"""
            mod.write_bytes(original)
            sources = {p.name: sha256(p.read_bytes()).hexdigest() for p in (mod, lib)}
            def diagnose(c, s):
                return direct_sites(c, s, ["rustc", "--crate-type", "lib"], root)
            self.assertNotIn("__quiet", diagnose(root, sources).get(mod.name, {}))
            edits, proof = transform(root, sources, None, diagnose, probe_hidden=True)
            self.assertEqual(proof["hidden_inline_diagnostics"]["candidate_identifiers"], 1)
            self.assertEqual(proof["raw_pointer_types_removed"], 2)
            self.assertEqual({"__quiet": original.index(b"__quiet")},
                             proof["selected_closed_inlines"]["dead_sites"][mod.name])
            self.assertNotIn(b"q_quiet", edits[mod.name])
            self.assertIn(b"fn __through_caller", edits[mod.name])
            self.assertIn(b"fn __reserved", edits[mod.name])
            self.assertIn(b"fn __in_literal", edits[mod.name])
            self.assertEqual(original, mod.read_bytes())
            self.assertEqual((edits, proof), recorded(proof)(root, sources))

    def test_reference_from_included_source_prevents_removal(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib = root / "lib.rs"
            mod = root / "fixture.rs"
            lib.write_text("mod fixture; pub use fixture::live;")
            original = b'#[inline]\nunsafe extern "C" fn __called(p: *const u8) -> *const u8 {p}\ninclude!("live.inc");'
            mod.write_bytes(original)
            (root / "live.inc").write_text("pub unsafe fn live(p: *const u8) -> *const u8 { __called(p) }")
            sources = {p.name: sha256(p.read_bytes()).hexdigest() for p in (mod, lib)}
            def diagnose(c, s):
                return direct_sites(c, s, ["rustc", "--crate-type", "lib"], root)
            diagnose(root, sources)
            with self.assertRaises(subprocess.CalledProcessError):
                transform(root, sources, None, diagnose, probe_hidden=True)
            self.assertEqual(original, mod.read_bytes())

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
