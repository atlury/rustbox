#!/usr/bin/env python3
"""Verify source and namespace scope for composed routing archive removals."""
# SPDX-License-Identifier: GPL-2.0-or-later
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from iproute2_private_exports import INVENTORY, candidate_namespace, checked_engine, checked_stage
from verify_unused_type_rebase import ROOT, digest, read


class RouteExports(unittest.TestCase):
    def test_scopes_and_recount(self):
        proof = read(INVENTORY)
        release = {"iproute2_namespaced_symbols":{}}
        for name,engine in proof["engines"].items():
            self.assertTrue(all(Path(proof["sites"][h]["module"]).name != "rt_names.rs" for h in engine["sites"].values()))
            release["iproute2_namespaced_symbols"][name] = sorted(engine["sites"])
        name = "bridge"
        function, ref = next(iter(proof["engines"][name]["sites"].items()))
        stage = dict(engine=name,inventory_sha256=digest(INVENTORY),functions={function:ref},
                     raw_pointer_types_removed=proof["sites"][ref]["pointer_types"])
        self.assertEqual(checked_stage(name,stage)["functions"],1)
        with self.assertRaises(ValueError):
            checked_stage("rdma",stage)
        with self.assertRaises(ValueError):
            checked_stage(name,dict(stage,raw_pointer_types_removed=0))
        expected = candidate_namespace(release,{name:stage})
        self.assertNotIn(function,expected[name])
        self.assertIn(function,release["iproute2_namespaced_symbols"][name])
        for engine in expected.keys()-{name}:
            self.assertEqual(expected[engine],release["iproute2_namespaced_symbols"][engine])

    def test_pinned_parent(self):
        proof = read(INVENTORY)
        control = ROOT/"work/analysis/patch-refreshed-projection/release.json"
        if not control.exists():
            self.skipTest("pinned local compiler control is unavailable")
        for name,item in proof["engines"].items():
            key = item["archive"]
            self.assertEqual(checked_engine(control,key,None),name)
            with self.assertRaises(ValueError):
                checked_engine(control,key,dict(archive=key,candidate_sha256="modified"))


if __name__ == "__main__":
    unittest.main()
