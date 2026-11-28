#!/usr/bin/env python3
"""0BSD. Exercise discarded Rust section ownership and live ELF address checks."""
from hashlib import sha256
import json
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from preview_cargo_multicall import retain_link_map
from rank_discarded_c_exports import mapped_functions, private_engine_exports, tested_map


class LinkerSections(unittest.TestCase):
    def test_candidate_map_requires_the_tested_elf_and_archive_inputs(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            def save(path, obj):
                path.write_text(json.dumps(obj))
                return sha256(path.read_bytes()).hexdigest()
            elf = root / "rustbox"
            elf.write_bytes(b"candidate")
            elf_sha = sha256(elf.read_bytes()).hexdigest()
            control = root / "release.json"
            control_sha = save(control, dict(binary=dict(sha256="old-elf"),
                                             source_library_sha256={"one.a":"original", "two.a":"same"}))
            row = dict(pilot=dict(control_sha256="original", candidate_sha256="new"))
            selected = dict(parent_link_sha256=control_sha, parent_binary_sha256="old-elf",
                            counts={"all":{"after":42}}, archives={"one.a":row})
            selection = save(root / "selection.json", selected)
            raw = root / "link.map"
            raw.write_bytes(b" GNU ld map " * 200000)
            archive = root / "link.map.gz"
            receipt = retain_link_map(raw, archive)
            self.assertEqual(receipt, retain_link_map(raw, root / "copy.gz"))
            comparison = dict(candidate_link_map=receipt, parent_link_report_sha256=control_sha,
                              selection_sha256=selection,
                              parent=dict(sha256="old-elf", archive_sha256={"one.a":"original"}),
                              candidate=dict(sha256=elf_sha, archive_sha256={"one.a":"new"}))
            commands = dict(selection_sha256=selection, binary_sha256=elf_sha, side="candidate",
                            suites={"gcc":{"passed":3}}, comparisons=3)
            evidence = dict(selection_sha256=selection, counts=selected["counts"], link=comparison, commands=commands)
            proof_sha = save(root / "verified.json", evidence)
            unpacked = root / "decoded"
            self.assertEqual(tested_map(control, root, archive, elf, unpacked),
                             ({"one.a":"new", "two.a":"same"}, elf_sha, proof_sha, selection))
            self.assertEqual(unpacked.read_bytes(), raw.read_bytes())
            receipt["sha256"] = "incorrect"
            save(root / "verified.json", evidence)
            with self.assertRaisesRegex(ValueError, "raw link map"):
                tested_map(control, root, archive, elf, root / "bad")
            archive.write_bytes(b"wrong map")
            with self.assertRaisesRegex(ValueError, "compressed link map"):
                tested_map(control, root, archive, elf, root / "another")
            elf.write_bytes(b"wrong executable")
            with self.assertRaisesRegex(ValueError, "executable"):
                tested_map(control, root, archive, elf, root / "another")

    def test_matching_private_engine_exports_only(self):
        key = "work/analysis/e2fsprogs-1.47.4/target/release/libe2fsck_audit.a"
        fn = dict(archive_identifier_uses=1, unqualified_symbol_in_elf=False, pointer_types=3)
        rows = {key:{name:fn for name in ("unused","kept","public","exported")}}
        original = dict(source_library_sha256={key:"base"},
                        e2fsprogs_namespaced_symbols={"e2fsck":["unused","kept","exported"]})
        selected = dict(archives={key:dict(pilot=dict(candidate_sha256="changed"))})
        elf_symbols = {b"rustbox_e2fsprogs_e2fsck_private_kept", b"exported"}
        result = private_engine_exports(rows, selected, original, {key:"changed"}, elf_symbols)
        self.assertEqual(set(result[key]["functions"]), {"unused"})
        self.assertEqual(result[key]["pointer_types"], 3)
        self.assertFalse(private_engine_exports(rows, selected, original, {key:"base"}, elf_symbols))

    def test_discarded_ownership(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "link.map"
            path.write_bytes(b"""Discarded input sections
 .text.private_fn
                0x0 0x10 /work/.rustbox-namespaced-12-libsmall.a(rust.abc.rcgu.o)
 .text.shared 0x0 0x20 /work/libsmall.a(rust.abc.rcgu.o)
 .text.native 0x0 0x10 /work/libsmall.a(native.o)
 .text.zero 0x0 0x0 /work/libsmall.a(rust.rcgu.o)
 .text.ambiguous 0x0 0x20 /work/libduplicate.a(rust.rcgu.o)
Memory Configuration
Linker script and memory map
 .text.unlikely.shared.cold
                0x401000 0x40 /work/libsmall.a(rust.abc.rcgu.o)
                0x401000 live
""")
            archives = ("a/libsmall.a", "a/libduplicate.a", "b/libduplicate.a")
            with patch("subprocess.check_output", return_value=b"live T 401000 40\n"):
                discarded, names, matches = mapped_functions(path, "nm", "elf", archives)
            self.assertEqual(discarded, {archives[0]: {b"private_fn"}})
            self.assertEqual(names, {b"live"})
            self.assertEqual(matches, 1)
            with patch("subprocess.check_output", return_value=b"live T 402000 40\n"):
                with self.assertRaisesRegex(ValueError, "address differs"):
                    mapped_functions(path, "nm", "elf", archives)


if __name__ == "__main__":
    unittest.main()
