#!/usr/bin/env python3
"""Check that multiple direct engines share one namespacing pass alongside Cargo inputs."""
# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import qualify_unused_type_batch as group
from verify_unused_type_rebase import write_result, digest


class GroupedDirectLink(unittest.TestCase):
    def test_two_direct_engines_and_cargo(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            records = {}
            direct = {}
            routing = {}
            for name, package in (("mke2fs","e2fsprogs-1.47.4"), ("e2fsck","e2fsprogs-1.47.4"),
                                  ("ip","iproute2-7.3.0"), ("tc","iproute2-7.3.0"), ("attr","attr-2.6.0")):
                key = f"work/analysis/{package}/lib{name}_audit.a"
                row = dict(archive=key, control_sha256="old-" + name, candidate_sha256="new-" + name)
                if package.startswith("e2fsprogs"):
                    row.update(rustc_archive=key, unused_after_foreign={})
                    direct[name] = key
                if package.startswith("iproute2"):
                    row.update(cargo_archive=key, unused_after_foreign={})
                    routing[name] = key
                (root / name).mkdir()
                if name in routing:
                    candidate = root / name / Path(key).name
                    candidate.write_bytes(name.encode())
                    row["candidate_sha256"] = digest(candidate)
                write_result(root / name / "pilot.json", row)
                records[key] = dict(directory=name, pilot=row)
            control = root / "release.json"
            write_result(control, {"binary":{"sha256":"elf"}})
            selected = root / "selection.json"
            write_result(selected, dict(parent_link_sha256=digest(control), parent_binary_sha256="elf", archives=records))

            def direct_inputs(release, engines, directories, *, control_hash, capture):
                self.assertEqual(control_hash, digest(control))
                self.assertEqual(capture, {})
                self.assertEqual({e: r["archive"] for e,r in engines.items()}, direct)
                self.assertEqual(set(directories), set(direct))
                def build(side, stage):
                    prefix = "old-" if side == "parent" else "new-"
                    return list(direct), set(direct), {"engine_sha256": {e:prefix+e for e in direct}}
                return build

            def routing_inputs(release, archives, engines, resolve, *, control_hash, capture, private_stages):
                self.assertEqual(control_hash, digest(control))
                self.assertEqual(capture, {})
                self.assertEqual(private_stages, {})
                self.assertEqual(archives, set(routing.values()))
                self.assertEqual(set(engines), set(routing))
                def build(side, stage):
                    hashes = {"bridge": "unchanged-bridge"}
                    for engine, key in routing.items():
                        archive, sha = resolve(engine, key, "old-" + engine)
                        self.assertEqual(sha, digest(archive))
                        hashes[engine] = sha if side == "candidate" else "old-" + engine
                    return [*routing, "bridge"], set(routing), {"engine_archive_sha256": hashes}
                return build

            def cargo_inputs(release, directory, row, namespace):
                def build(side, stage):
                    field = "control_sha256" if side == "parent" else "candidate_sha256"
                    return ["attr"], {"attr"}, {"archive_sha256":row[field]}
                return build

            def inspect(link, raw, log, output, prepare, exercise, *, keep_candidate_map):
                self.assertTrue(keep_candidate_map)
                for side, field in (("parent","control_sha256"), ("candidate","candidate_sha256")):
                    files, changed, metadata = prepare(side, root)
                    self.assertEqual(len(files), 6)
                    self.assertEqual(set(files) - {"bridge"}, changed)
                    self.assertEqual(metadata["archive_sha256"], {k:r["pilot"][field] for k,r in records.items()})

            with patch.object(group, "ROOT", root), patch.object(group, "qualified_inputs", cargo_inputs), \
                 patch.object(group, "e2fs_inputs", side_effect=direct_inputs) as mapper, \
                 patch.object(group, "routing_inputs", side_effect=routing_inputs) as route_mapper, \
                 patch.object(group, "preview_link", side_effect=inspect) as linker:
                group.relink(control, root / "log", selected, root / "out")
                mapper.assert_called_once()
                route_mapper.assert_called_once()
                linker.assert_called_once()


if __name__ == "__main__":
    unittest.main()
