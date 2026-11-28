#!/usr/bin/env python3
"""Choose the greatest compatible cold build while preserving explicitly selected inputs."""
# SPDX-License-Identifier: 0BSD
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import grouped_owned_routes as routes
from qualify_package_rebuilds import qualify, stronger_archives
from qualify_iproute2_combined_names import write_result
from verify_unused_type_rebase import digest, read


class Selection(unittest.TestCase):
    def test_owned_filter_receipt_keeps_selection_hash(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            control, previous = root / "control.json", root / "previous.json"
            write_result(control, {"release": "fixture"})
            key = "work/analysis/iproute2-7.3.0/libip_archive.a"
            row = dict(control_sha256="old", candidate_sha256="new", group_helper_sha256="helper")
            selected = dict(parent_link_sha256=digest(control), parent_binary_sha256="parent",
                            archives={key: dict(directory="fixture", pilot=row)}, counts={})
            write_result(previous, selected)
            linked = root / "linked"
            linked.mkdir()
            elf = linked / "rustbox"
            elf.write_bytes(b"candidate")
            write_result(linked / "comparison.json", dict(
                parent_link_report_sha256=digest(control), selection_sha256=digest(previous),
                parent=dict(sha256="parent", archive_sha256={key: "old"}),
                candidate=dict(sha256=digest(elf), archive_sha256={key: "new"})))
            reports = {"ip": {"group": "group-report", "route": "route-report"}}
            reference = read(routes.PUBLIC)
            filters = dict(engines=reports, archive_evidence_sha256=digest(routes.ARCHIVES),
                           public_reference_sha256=digest(routes.PUBLIC),
                           comparisons={name: reference[name] for name in routes.FIELDS})
            commands = dict(binary_sha256=digest(elf), selection_sha256=digest(previous),
                            side="candidate", comparisons=2, owned_route_tables=filters,
                            suites={f"iproute2-{cc}": {"passed": 1} for cc in ("gcc", "clang")})
            write_result(root / "commands.json", commands)
            with patch("qualify_package_rebuilds.plan", return_value=selected), \
                 patch.object(routes, "archive_checks", return_value=reports):
                qualify(control, previous, root / "unused", root, [], "unused")
                self.assertEqual(read(root / "verified.json")["previous_selection_sha256"], digest(previous))
                filters["comparisons"] = {}
                write_result(root / "commands.json", commands)
                with self.assertRaisesRegex(ValueError, "owned route-table checks"):
                    qualify(control, previous, root / "unused", root, [], "unused")
                filters["comparisons"] = {name: reference[name] for name in routes.FIELDS}
                reports["ip"]["protodown"] = "protodown-report"
                write_result(root / "commands.json", commands)
                with self.assertRaisesRegex(ValueError, "public protodown queries"):
                    qualify(control, previous, root / "unused", root, [], "unused")
                from test_iproute2_protodown import PUBLIC_REFERENCE
                filters["protodown_queries"] = read(routes.ROOT / "evidence" / PUBLIC_REFERENCE)["profiles"]["empty"]
                write_result(root / "commands.json", commands)
                qualify(control, previous, root / "unused", root, [], "unused")
                self.assertEqual(read(root / "verified.json")["commands"], commands)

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
