#!/usr/bin/env python3
"""A retried compiler receipt must reach the final executable checks."""
# SPDX-License-Identifier: 0BSD
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import cargo_archive_pilot as cargo
import qualify_ffi_cohort as cohort


class RetryTests(unittest.TestCase):
    def test_retry_during_last_link(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "schedule.json").write_text(json.dumps({"cohorts": [["a"]]}))
            receipt = root / "cohort-1.json"
            def record(verified, failures):
                receipt.write_text(json.dumps(dict(verified=verified, failures=failures, unchanged={})))
            record({}, {"a": "retry pending"})
            attempted = []
            def link(args):
                attempted.append(args[-3])
                if len(attempted) == 1:
                    record({"a": {}}, {})
                    return subprocess.CompletedProcess(args, 1)
                return subprocess.CompletedProcess(args, 0)
            with patch.object(cohort.subprocess, "run", side_effect=link), patch.object(cohort, "public_suites") as public:
                cohort.follow(root/"control", root/"base", root, root/"log", root/"out", "volume", 1)
            self.assertEqual(len(attempted), 2)
            self.assertNotEqual(*attempted)
            public.assert_called_once_with(attempted[-1])

    def test_changed_peer_requires_physical_qualification(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            control, parent, peer = (root / n for n in ("control", "parent", "peer"))
            key = "work/analysis/sed-4.10/pkg.a"
            control.write_text(json.dumps({"source_library_sha256": {key: "original"}}))
            base = dict(parent_link_sha256=cohort.digest(control), parent_binary_sha256="old ELF",
                        counts={"all": {"after": 45}}, archives={})
            parent.write_text(json.dumps(base))
            pilot = dict(control_sha256="original", candidate_sha256="changed", raw_pointer_types_removed=5)
            selected = dict(base, counts={"all": {"after": 40}}, archives={key: {"pilot": pilot}})
            peer.write_text(json.dumps(selected))
            with self.assertRaises(ValueError):
                cohort.compatible_selection(control, parent, peer)
            self.assertEqual(cohort.compatible_selection(control, parent, peer, allow_changed=True), selected)
            current = dict(pilot, candidate_sha256="earlier candidate", raw_pointer_types_removed=2,
                           parent_sources_sha256="src", bounded_parser="previous bounded algorithm")
            parent.write_text(json.dumps(dict(base, archives={key: {"pilot": current}}, counts={"all": {"after": 43}})))
            pilot["parent_sources_sha256"] = "src"
            peer.write_text(json.dumps(selected))
            with self.assertRaises(ValueError):
                cohort.compatible_selection(control, parent, peer, allow_changed=True)

    def test_snapshot_survives_checkout_edits(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / "scripts"
            scripts.mkdir()
            module = scripts / "replay.py"
            module.write_text("original")
            with patch.object(cargo, "ROOT", root):
                mount = cargo.snapshot_driver_mount(root)
            module.write_text("later")
            self.assertEqual(mount, ["-v", f"{root.resolve()}/driver-snapshot:/work/scripts:ro"])
            self.assertEqual((root/"driver-snapshot/replay.py").read_text(), "original")


if __name__ == "__main__":
    unittest.main()
