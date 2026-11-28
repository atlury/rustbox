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
    def test_closed_helpers_bind_to_the_final_owned_engine_inputs(self):
        from build_closed_inlines import SOURCE
        previous = dict(group_helper_sha256="group", raw_pointer_types_removed=100,
                        candidate_sources_sha256="parent", candidate_sha256="original")
        groups = dict(private_helpers_removed=1, raw_pointer_types_removed=3, dead_sites={"rt.rs":{"__dead":12}},
                      scanner_source_sha256=promote.digest(SOURCE))
        stage = dict(selected_closed_inlines=groups, diagnostic_sources_sha256="parent", hidden_inline_diagnostics={})
        candidate = dict(previous, route_closed_inlines=stage, raw_pointer_types_removed=103,
                         candidate_sources_sha256="candidate", candidate_sha256="new")
        self.assertTrue(promote.extends_owned_tables(candidate, previous))
        self.assertFalse(promote.extends_owned_tables({**candidate, "raw_pointer_types_removed":104}, previous))
        self.assertFalse(promote.extends_owned_tables({**candidate, "route_closed_inlines":
            {**stage, "diagnostic_sources_sha256":"different"}}, previous))

    def test_bounded_iterator_extends_the_exact_prior_engine_sources(self):
        from bounded_cmsg_next import HELPER, ORIGINAL
        previous = dict(raw_pointer_types_removed=546, group_helper_sha256="group", helper_sha256="route",
                        candidate_sha256="old", candidate_sources_sha256="old-input", candidate_module_sha256="old-module")
        iterator = dict(ancillary_iterator_sha256=ORIGINAL, helper_sha256=promote.digest(HELPER),
                        parent_sources_sha256="old-input", modules={"libnetlink.rs": 6}, raw_pointer_types_removed=6)
        row = dict(previous, route_cmsg=iterator, raw_pointer_types_removed=552, candidate_sources_sha256="new-input")
        self.assertTrue(promote.extends_owned_tables(row, previous))
        self.assertFalse(promote.extends_owned_tables(dict(row, route_cmsg=dict(iterator, parent_sources_sha256="other")), previous))
        with self.assertRaises(ValueError):
            promote.extends_owned_tables(dict(row, route_cmsg=dict(iterator, modules={"libnetlink.rs": 5})), previous)

    def test_unused_layouts_follow_the_exact_previous_reader_source(self):
        from build_unused_c_types import SELECTOR
        parent = dict(group_helper_sha256="g", candidate_sources_sha256="before", raw_pointer_types_removed=10)
        stage = dict(scanner_sha256=promote.digest(SELECTOR), parent_sources_sha256="before",
                     raw_pointer_types_removed=2, changed_modules=1, removed_declarations={"struct": 1})
        row = dict(parent, route_unused_layouts=stage, candidate_sources_sha256="after", raw_pointer_types_removed=12)
        self.assertTrue(promote.extends_owned_tables(row, parent))
        for update in (dict(scanner_sha256="wrong"), dict(parent_sources_sha256="other"), dict(raw_pointer_types_removed=3)):
            self.assertFalse(promote.extends_owned_tables(dict(row, route_unused_layouts=dict(stage, **update)), parent))

    def test_scalar_readers_bind_native_widths_and_input_sources(self):
        from iproute2_attr_readers import CANONICAL, ORIGINAL, TEMPLATE
        parent = dict(group_helper_sha256="group", candidate_sources_sha256="prior",
                      candidate_sha256="archive", raw_pointer_types_removed=10)
        readers = dict(originals_sha256=ORIGINAL, template_sha256=promote.digest(TEMPLATE),
                       canonical_header_sha256=CANONICAL, modules={"libnetlink.rs": ["rta_getattr_u64"]},
                       parent_sources_sha256="prior", raw_pointer_types_removed=3)
        row = dict(parent, route_attr_readers=readers, candidate_sources_sha256="new", raw_pointer_types_removed=13)
        self.assertTrue(promote.extends_owned_tables(row, parent))
        self.assertFalse(promote.extends_owned_tables(dict(row, route_attr_readers=dict(readers, parent_sources_sha256="wrong")), parent))
        with self.assertRaises(ValueError):
            promote.extends_owned_tables(dict(row, route_attr_readers=dict(readers, raw_pointer_types_removed=6)), parent)

    def test_protodown_retains_the_two_existing_tables_and_declarations(self):
        parent = dict(raw_pointer_types_removed=538, route_declaration_parent={"source": "a"},
                      group_helper_sha256="group", helper_sha256="route", candidate_sha256="old",
                      candidate_sources_sha256="old-input", candidate_module_sha256="old-module")
        row = dict(parent, raw_pointer_types_removed=546, protodown_helper_sha256="third",
                   protodown_pointer_types_removed=8, candidate_sha256="new",
                   candidate_sources_sha256="new-input", candidate_module_sha256="new-module")
        self.assertTrue(promote.extends_owned_tables(row, parent))
        for edits in ({"route_declaration_parent": None}, {"helper_sha256": "other"},
                      {"group_helper_sha256": "other"}, {"raw_pointer_types_removed": 547},
                      {"unexpected_cleanup": True}):
            self.assertFalse(promote.extends_owned_tables(dict(row, **edits), parent))
        both = dict(row, route_stdio=dict(provider="a.rs", reexporting_modules=["b.rs"],
                    parent_sources_sha256=row["candidate_sources_sha256"], raw_pointer_types_removed=18),
                    raw_pointer_types_removed=564, candidate_sources_sha256="final-input")
        self.assertTrue(promote.extends_owned_tables(both, parent))
        self.assertTrue(promote.extends_owned_tables(both, row))
        self.assertFalse(promote.extends_owned_tables(both, dict(row, candidate_sources_sha256="other")))

    def test_socket_layouts_bind_to_the_selected_engine(self):
        from share_socket_message_layouts import PINS
        parent = dict(group_helper_sha256="group", raw_pointer_types_removed=14,
                      candidate_sources_sha256="old", candidate_sha256="old-elf")
        group = dict(header_provider="one", vector_provider="one", modules=["one","two"], pointer_types_removed=4)
        stage = dict(declaration_sha256=PINS, groups=[group], raw_pointer_types_removed=4, parent_sources_sha256="old")
        row = dict(parent, route_socket_layouts=stage, raw_pointer_types_removed=18, candidate_sources_sha256="new")
        self.assertTrue(promote.extends_owned_tables(row,parent))
        self.assertFalse(promote.extends_owned_tables(dict(row, raw_pointer_types_removed=17),parent))
        self.assertFalse(promote.extends_owned_tables(dict(row, route_socket_layouts=dict(stage, parent_sources_sha256="other")),parent))
        with self.assertRaises(ValueError):
            promote.extends_owned_tables(dict(row, route_socket_layouts=dict(stage, groups=[])),parent)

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
