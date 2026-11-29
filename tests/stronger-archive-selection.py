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
from qualify_ffi_cohort import compatible_selection
from preview_e2p_error_names import acl_iterator_symbols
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

    def test_acl_namespace_survives_private_helper_removal(self):
        pin = read(routes.ROOT / "batches/e2fsprogs-acl-iterator-symbols.json")
        row = dict(archive="libdebugfs_audit.a", ffi_passes={"e2fs-acl-bytes": {"facts": pin}})
        expected, observed = {"debugfs": ["existing"]}, {"debugfs": ["existing", *pin["added"]]}
        adjusted, extra = acl_iterator_symbols(expected, observed, {"debugfs": {"closed_inline_parent": row}})
        self.assertEqual(adjusted["debugfs"], sorted(observed["debugfs"]))
        self.assertEqual(extra["debugfs"], sorted(pin["added"]))
        with self.assertRaisesRegex(ValueError, "without its compiler input"):
            acl_iterator_symbols(expected, observed, {"debugfs": {"archive": row["archive"]}})

    def test_changed_archives_preserve_nested_bounded_implementations(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = "work/analysis/e2fsprogs-1.47.4/program-translations/cargo-target/debugfs/release/libdebugfs_audit.a"
            control, base, candidate = (root / name for name in ("control", "base", "candidate"))
            write_result(control, dict(source_library_sha256={key: "original"}))
            walk = dict(before="old", after="safe", facts=dict(helper_sha256="acl", raw_pointer_types_removed=26))
            prior = dict(archive=key, control_sha256="original", candidate_sha256="prior",
                         parent_sources_sha256="upstream", raw_pointer_types_removed=50,
                         rustc_archive=True, ffi_passes={"e2fs-acl-bytes": walk})
            def manifest(row, remaining):
                return dict(parent_link_sha256=digest(control), parent_binary_sha256="release",
                            archives={key: dict(pilot=row, directory="source")}, counts={"all": {"after": remaining}})
            write_result(base, manifest(prior, 500))
            builds = root / "cold"
            valid, stale = builds / "valid", builds / "stale"
            for path in (valid, stale):
                path.mkdir(parents=True)
            changed = dict(prior, candidate_sha256="new", raw_pointer_types_removed=65,
                           ffi_passes={}, ffi_parent=prior)
            lost = dict(changed, ffi_parent=None, candidate_sha256="stale", raw_pointer_types_removed=100)
            write_result(valid / "pilot.json", changed)
            write_result(stale / "pilot.json", lost)
            self.assertEqual(stronger_archives(base, [builds], []), [valid])
            write_result(candidate, manifest(changed, 485))
            self.assertEqual(compatible_selection(control, base, candidate, allow_changed=True), read(candidate))
            write_result(candidate, manifest(lost, 450))
            with self.assertRaisesRegex(ValueError, "loses an accepted reduction"):
                compatible_selection(control, base, candidate, allow_changed=True)
            with self.assertRaisesRegex(ValueError, "drops a bounded implementation"):
                qualify(control, base, root / "log", root / "out", [stale], "unused")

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
