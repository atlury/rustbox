#!/usr/bin/env python3
"""Check shared Rust runtime extraction when the archiver changes directory."""
# SPDX-License-Identifier: GPL-3.0-or-later
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from link_rustbox_multicall import coalesce_identical_archive_members


class ArchivePaths(unittest.TestCase):
    def test_relative_inputs(self):
        with TemporaryDirectory() as tmp:
            previous = Path.cwd()
            os.chdir(tmp)
            try:
                for name in ("shared", "first", "second"):
                    subprocess.run(["cc", "-x", "c", "-c", "-", "-o", name + ".o"],
                                   input=f"int {name}(void) {{ return 1; }}".encode(), check=True)
                inputs = Path("inputs")
                inputs.mkdir()
                for name, private in (("provider", "first"), ("consumer", "second")):
                    subprocess.run(["ar", "rcs", inputs / (name + ".a"), "shared.o", private + ".o"], check=True)
                result, members, size = coalesce_identical_archive_members(
                    inputs / "provider.a", inputs / "consumer.a", Path("out"), "fixture")
                self.assertEqual(members, ["shared.o"])
                self.assertEqual(size, Path("shared.o").stat().st_size)
                self.assertEqual(subprocess.check_output(["ar","t",result], text=True).splitlines(), ["second.o"])
            finally:
                os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
