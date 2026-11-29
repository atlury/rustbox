#!/usr/bin/env python3
"""Check composition and stale-parent rejection without running a second cold build."""
# SPDX-License-Identifier: GPL-3.0-or-later
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from enroll_linked_ffi_passes import pass_gains


def receipt(parent, before, after, gain):
    return dict(ffi_parent=parent, parent_sources_sha256="control", candidate_sources_sha256=after,
                ffi_order=["shared-layouts"], raw_pointer_types_removed=(parent or {}).get("raw_pointer_types_removed", 0) + gain,
                ffi_passes={"shared-layouts": dict(before=before, after=after, facts=dict(raw_pointer_types_removed=gain))})


class Composition(unittest.TestCase):
    def setUp(self):
        self.first = receipt(None, "control", "one", 10)
        self.second = receipt(self.first, "one", "two", 4)

    def test_incremental_and_cumulative(self):
        self.assertEqual(pass_gains(self.second, self.first), {"shared-layouts": 4})
        self.assertEqual(pass_gains(self.second, None), {"shared-layouts": 14})
        self.assertIsNone(pass_gains(self.second, self.second))
        self.assertIsNone(pass_gains(self.second, receipt(None, "control", "other", 8)))

    def test_disconnected_sources(self):
        broken = deepcopy(self.second)
        broken["ffi_passes"]["shared-layouts"]["before"] = "unrelated"
        with self.assertRaises(ValueError):
            pass_gains(broken, None)

    def test_duplicate_and_mismatched_counts(self):
        broken = deepcopy(self.second)
        broken["ffi_order"] *= 2
        with self.assertRaises(ValueError):
            pass_gains(broken, self.first)
        broken = dict(self.second, raw_pointer_types_removed=20)
        with self.assertRaises(ValueError):
            pass_gains(broken, self.first)


if __name__ == "__main__":
    unittest.main()
