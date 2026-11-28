#!/usr/bin/env python3
"""Verify cold archive reuse across a stronger selection and reject missing proof inputs."""
# SPDX-License-Identifier: 0BSD
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import reuse_selected_ffi_builds as reuse
from verify_unused_type_rebase import digest, write_result


class ReuseTests(unittest.TestCase):
    def test_parent_coverage_hash_and_gain(self):
        with TemporaryDirectory() as tmp, patch.object(reuse, "ROOT", Path(tmp).resolve()):
            folder = Path(tmp) / "cold"
            folder.mkdir()
            key = "work/analysis/pkg/libdemo.a"
            archive = folder / "libdemo.a"
            archive.write_bytes(b"compiled")
            row = dict(archive=key, ffi_order=["a", "b"], control_sha256=digest(archive), candidate_sha256=digest(archive),
                       raw_pointer_types_removed=5,
                       ffi_passes={k: {"facts": {"raw_pointer_types_removed": n}} for k, n in (("a", 2), ("b", 3))})
            write_result(folder / "pilot.json", row)
            outer = dict(ffi_order=["c"], ffi_parent=row, control_sha256=digest(archive))
            def candidate(wanted, parents):
                return reuse.proof_for(key, wanted, {"pilot": outer}, parents, [folder], "source")
            base = [(None, {})]
            proof = candidate(["b"], base)
            self.assertEqual((proof["gain"], proof["directory"], proof["passes"]), (5, "cold", {"a": 2, "b": 3}))
            self.assertIsNone(candidate(["c"], base))
            self.assertIsNone(candidate(["a", "absent"], base))
            self.assertIsNone(candidate(["a"], [("elsewhere", {key: {"pilot": {"another": 1}}})]))
            archive.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "retained cold build differs"):
                candidate(["a"], base)


if __name__ == "__main__":
    unittest.main()
