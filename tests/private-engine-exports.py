#!/usr/bin/env python3
"""0BSD. Verify per-engine source and symbol boundaries for private C exports."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from build_e2fsprogs_private_exports import candidate_symbols, compatible_parent, source_edits


class PrivateEngineExports(unittest.TestCase):
    def test_unreferenced_cycles_and_reachable_callees(self):
        from private_export_groups import closed_names
        bodies = {
            b"a":Counter({b"a":1, b"b":1}),
            b"b":Counter({b"b":2, b"a":1}),
            b"c":Counter({b"c":1, b"d":1}),
            b"d":Counter({b"d":1, b"e":1}),
            b"e":Counter({b"e":1, b"d":1}),
        }
        refs = sum(bodies.values(), Counter())
        refs[b"c"] += 1
        self.assertEqual(closed_names(refs, bodies), {b"a", b"b"})
        refs[b"a"] += 1
        self.assertEqual(closed_names(refs, bodies), set())
        refs[b"b"] = 1
        with self.assertRaisesRegex(ValueError,"overlapping"):
            closed_names(refs, bodies)


    def test_source_spelling_and_nested_objects(self):
        functions = {
            "gone": b"#[no_mangle]\npub unsafe extern \"C\" fn gone(p: *mut u8) { *p = 1; }",
            "called": b"#[no_mangle]\npub unsafe extern \"C\" fn called(p: *mut u8) { *p = 2; }",
            "assembly": b"#[no_mangle]\npub unsafe extern \"C\" fn assembly(p: *mut u8) { opaque!(); }",
            "nested": b"#[no_mangle]\npub unsafe extern \"C\" fn nested(p: *mut u8) { #[used] static VALUE: u8 = 1; }",
        }
        data = b"\n".join(functions.values()) + b"\n"
        with TemporaryDirectory() as temp:
            folder = Path(temp)
            files = {"lib.rs":data, "other.rs":b"unsafe fn invoke() { called(0 as *mut u8); }\n"}
            for name,body in files.items():
                (folder/name).write_bytes(body)
            sources = {name:sha256(body).hexdigest() for name,body in files.items()}
            sites = {name:dict(module="lib.rs",function_sha256=sha256(body).hexdigest(),pointer_types=1) for name,body in functions.items()}
            edits,rows = source_edits(folder,sources,None,sites,exact=False)
            self.assertEqual(set(rows), {"gone"})
            self.assertEqual(edits["lib.rs"][len(functions["gone"]):],data[len(functions["gone"]):])
            self.assertNotIn(b"gone",edits["lib.rs"])
            self.assertEqual(len(edits["lib.rs"]),len(data))
            with self.assertRaisesRegex(ValueError,"no longer match"):
                source_edits(folder,sources,None,sites,exact=True)

    def test_closed_group_replays_calls_across_two_modules(self):
        from build_e2fsprogs_private_exports import IDENT
        with TemporaryDirectory() as temp:
            root = Path(temp)
            sources, sites = {}, {}
            names = {b"foo", b"bar"}
            for name, other in (("foo","bar"),("bar","foo")):
                module = name + ".rs"
                body = ('#[no_mangle] pub unsafe extern "C" fn '+name+'(p: *mut u8) { '+other+'(p); }').encode()
                (root/module).write_bytes(body)
                sources[module] = sha256(body).hexdigest()
                uses = Counter(n.decode() for n in IDENT.findall(body) if n in names)
                sites[name] = dict(module=module, function_sha256=sources[module], pointer_types=1,
                                   identifier_uses=2, group_references=dict(uses))
            changed, removed = source_edits(root, sources, None, sites, exact=True)
            self.assertEqual(removed, sites)
            self.assertTrue(all(not body.strip() for body in changed.values()))
            external = b'unsafe fn live() { foo(0 as *mut u8); }'
            (root/"third.rs").write_bytes(external)
            sources["third.rs"] = sha256(external).hexdigest()
            changed, removed = source_edits(root, sources, None, sites, exact=False)
            self.assertFalse(changed)
            self.assertFalse(removed)

    def test_ancestor_must_reproduce_the_ranked_archive(self):
        first = dict(candidate_sha256="original", raw_pointer_types_removed=2)
        second = dict(candidate_sha256="original", ffi_parent=first)
        self.assertTrue(compatible_parent(second, first, "original"))
        self.assertTrue(compatible_parent(second, second, "original"))
        self.assertFalse(compatible_parent(second, None, "original"))
        divergent = dict(first, raw_pointer_types_removed=4)
        self.assertFalse(compatible_parent(second, divergent, "original"))
        self.assertFalse(compatible_parent(dict(second, candidate_sha256="changed"), first, "original"))
        self.assertFalse(compatible_parent(second, dict(first, candidate_sha256="changed"), "original"))

    def test_namespace_is_engine_specific(self):
        key = "work/analysis/e2fsprogs-1.47.4/test/libe4defrag_audit.a"
        recipe = dict(ranking_sha256="rank",control_map_sha256="map",engine="e4defrag",archive_sha256="a",control_elf_sha256="elf",compiler_parent=None,functions={"private":{}})
        release = dict(source_library_sha256={key:"a"},binary=dict(sha256="elf"),
                       e2fsprogs_namespaced_symbols={"e4defrag":["kept","private"],"e2fsck":["kept","private"]})
        row = dict(archive=key,private_engine_exports=recipe)
        proof = dict(private_inventory_sha256="rank",map_sha256="map",elf_sha256="elf",
                     archives={key:dict(archive_sha256="a",approved_sites={"private":{}})})
        with patch("build_e2fsprogs_private_exports.read",return_value=proof):
            expected = candidate_symbols(release,{"e4defrag":dict(archive=key,ffi_parent=row)})
            with self.assertRaisesRegex(ValueError,"checked GNU linker"):
                candidate_symbols(release,{"e4defrag":dict(row, private_engine_exports=dict(recipe,functions={"kept":{}}))})
        self.assertEqual(expected,{"e4defrag":["kept"],"e2fsck":["kept","private"]})
        self.assertEqual(release["e2fsprogs_namespaced_symbols"]["e4defrag"],["kept","private"])
        with self.assertRaisesRegex(ValueError,"another engine"):
            candidate_symbols(release,{"e2fsck":row})


if __name__ == "__main__":
    unittest.main()
