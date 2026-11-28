#!/usr/bin/env python3
"""Choose the greatest compatible cold build while preserving explicitly selected inputs."""
# SPDX-License-Identifier: 0BSD
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from qualify_package_rebuilds import stronger_archives
from qualify_iproute2_combined_names import write_result


class Selection(unittest.TestCase):
    def test_stale_input_identical_output_and_explicit_override(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = "work/analysis/sed-4.10/archive.a"
            parent = dict(archive=key, control_sha256="c", candidate_sha256="d",
                          parent_sources_sha256="source", raw_pointer_types_removed=10)
            pinned = root / "base.json"
            write_result(pinned, {"archives": {key: {"pilot": parent}}})
            for label, count, edits in [
                ("a", 12, {}), ("b", 14, {}), ("c", 16, {"parent_sources_sha256": "stale"}),
                ("d", 19, {"control_sha256": "unrelated"}), ("e", 20, {"candidate_sha256": "c"})
            ]:
                folder = root / label
                folder.mkdir()
                write_result(folder / "pilot.json", {**parent, **edits, "raw_pointer_types_removed": count})
            self.assertEqual(stronger_archives(pinned, [root], []), [root / "b"])
            self.assertEqual(stronger_archives(pinned, [root], [root / "a"]), [root / "a"])


if __name__ == "__main__":
    unittest.main()
