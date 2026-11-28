#!/usr/bin/env python3
"""Promote a qualified IPRoute2 engine only on the declarations used to build it."""
# SPDX-License-Identifier: GPL-2.0-or-later
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import promote_owned_route_engines as promote


class RouteParents(unittest.TestCase):
    def test_exact_declaration_parent(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            control, base, trials, output = (root / n for n in ("release", "base", "cold", "result"))
            engine = trials / "ip"
            engine.mkdir(parents=True)
            control.write_bytes(b"fixture")
            key = "work/analysis/iproute2-7.3.0/target/libip_audit.a"
            archive = engine / Path(key).name
            archive.write_bytes(b"current")
            parent = dict(archive=key, raw_pointer_types_removed=4)
            row = dict(archive=key, candidate_sha256=promote.digest(archive), control_sha256="original",
                       raw_pointer_types_removed=7, route_declaration_parent=parent)
            promote.write_result(engine/"pilot.json", row)
            promote.write_result(trials/"ip.json", dict(link_sha256=promote.digest(control), archive=row))
            previous = dict(parent_link_sha256=promote.digest(control), archives={key:dict(directory="old", pilot=parent)},
                            counts={"all":{"after":90}})
            promote.write_result(base, previous)
            selected = dict(previous, archives={key:dict(directory="cold/ip", pilot=row)}, counts={"all":{"after":87}})
            with patch.object(promote,"ROOT",root), patch.object(promote,"archive_checks",return_value={"ip":{}}), \
                 patch.object(promote,"plan",return_value=selected) as compiler:
                proof = promote.promote(control, base, trials, output)
                self.assertEqual(proof["counts"]["all"]["after"], 87)
                self.assertEqual(promote.promote(control, base, trials, output), proof)
                previous["archives"][key]["pilot"] = {**parent, "newer_decl": True}
                promote.write_result(base, previous)
                self.assertIsNone(promote.promote(control, base, trials, output))
                self.assertEqual(compiler.call_count, 2)


if __name__ == "__main__":
    unittest.main()
