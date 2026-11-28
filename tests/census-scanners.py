#!/usr/bin/env python3
"""Check that a source census pins native scanners only for its own duration."""
# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_c_string_sources as scanners


class CensusScanners(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        crate = root / "tools/private-inlines"
        (crate / "src").mkdir(parents=True)
        self.source = crate / "src/main.rs"
        for path in (self.source, crate / "Cargo.lock", crate / "Cargo.toml", root / "rust-toolchain.toml"):
            path.write_text("fixture")
        scanner = root / "work/analysis/syntax-tools-native/release/scanner"
        scanner.parent.mkdir(parents=True)
        scanner.write_bytes(b"native scanner")
        for target, field, value in ((scanners, "ROOT", root), (sys, "platform", "darwin")):
            override = patch.object(target, field, value)
            override.start()
            self.addCleanup(override.stop)
        cargo = patch.object(scanners.subprocess, "run")
        self.cargo = cargo.start()
        self.addCleanup(cargo.stop)

    def test_reuse_nested_but_recheck_next_census(self):
        with scanners.census_scanners():
            snapshot = scanners.syntax_tool("scanner")
            with scanners.census_scanners():
                self.assertEqual(snapshot, scanners.syntax_tool("scanner"))
            self.assertEqual(self.cargo.call_count, 1)
            self.assertEqual(snapshot, scanners.syntax_tool("scanner", rebuild=True))
            self.assertEqual(self.cargo.call_count, 2)
        with scanners.census_scanners():
            self.assertEqual(snapshot, scanners.syntax_tool("scanner"))
        self.assertEqual(self.cargo.call_count, 3)

    def test_source_changes_fail_the_census(self):
        with self.assertRaisesRegex(ValueError, "scanner sources changed"):
            with scanners.census_scanners():
                scanners.syntax_tool("scanner")
                self.source.write_text("changed")
        self.assertIsNone(scanners._census_tools.get())


if __name__ == "__main__":
    unittest.main()
