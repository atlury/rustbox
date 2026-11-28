#!/usr/bin/env python3
"""0BSD. Exercise discarded Rust section ownership and live ELF address checks."""
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from rank_discarded_c_exports import mapped_functions


class LinkerSections(unittest.TestCase):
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
