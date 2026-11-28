#!/usr/bin/env python3
"""Exercise the archive difference gate without rebuilding the production routing engines."""
# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from reproduce_iproute2_link_inputs import unused_std_members


class RoutingArchiveTests(unittest.TestCase):
    def compare(self, original, rebuilt, *, member=b"std-fixture.long-name.rcgu.o", link_map=b"", mode=b"644"):
        def entry(name, content, permissions):
            header = name.ljust(16) + b"0".ljust(12) + b"0".ljust(6) * 2 + permissions.ljust(8)
            return header + str(len(content)).encode().ljust(10) + b"`\n" + content + b"\n" * (len(content) % 2)

        with TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "original.a", Path(tmp) / "librdma_audit.a"
            prefix = b"!<arch>\n" + entry(b"//", member + b"/\n", b"644")
            src.write_bytes(prefix + entry(b"/0", original, b"644"))
            dst.write_bytes(prefix + entry(b"/0", rebuilt, mode))
            return unused_std_members(src, dst, link_map)

    def test_discarded_std_object(self):
        result = self.compare(b"abc", b"def")
        self.assertEqual(set(result), {"std-fixture.long-name.rcgu.o"})
        hashes = result["std-fixture.long-name.rcgu.o"]
        self.assertNotEqual(hashes["installed_sha256"], hashes["rebuilt_sha256"])

    def test_selected_or_non_std_object(self):
        with self.assertRaisesRegex(ValueError, "outside the unused"):
            self.compare(b"abc", b"def", link_map=b"/build/librdma_audit.a(std-fixture.long-name.rcgu.o)")
        with self.assertRaisesRegex(ValueError, "outside the unused"):
            self.compare(b"abc", b"def", member=b"rdma-driver.rcgu.o")

    def test_metadata_or_no_difference(self):
        with self.assertRaisesRegex(ValueError, "headers"):
            self.compare(b"abc", b"def", mode=b"755")
        with self.assertRaisesRegex(ValueError, "without a localized difference"):
            self.compare(b"abc", b"abc")


if __name__ == "__main__":
    unittest.main()
