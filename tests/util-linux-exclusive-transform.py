#!/usr/bin/env python3
"""Exercise the accepted table/status bindings and rejection paths on the generated col input."""
# SPDX-License-Identifier: GPL-2.0-or-later
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from util_linux_exclusive import HELPER, replace
from verify_unused_type_rebase import ROOT


class ExclusiveBindings(unittest.TestCase):
    def setUp(self):
        path=ROOT/"work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-07-stable/src/text_utils/col.rs"
        if not path.is_file():
            self.skipTest("generated col compiler source unavailable")
        self.path=path
        self.data=path.read_bytes()

    def apply(self,data):
        a=data.index(b'#[inline]\nunsafe extern "C" fn err_exclusive_options(')
        b=data.index(b"\n}",a)+2
        return replace(data,a,b,HELPER.read_bytes())

    def test_borrowed_arrays_and_stable_neighbor_lines(self):
        changed,info=self.apply(self.data)
        self.assertEqual(info["raw_pointer_types_removed"],6)
        self.assertEqual(info["groups"],2)
        self.assertIn(b"static excl: [ul_excl_t; 2]",changed)
        self.assertIn(b"            &mut excl_st,",changed)
        for name in (b"pub const WEOF:",b"static excl:",b"fn xmalloc("):
            old=name.replace(b"static excl:",b"static mut excl:")
            self.assertEqual(changed[:changed.index(name)].count(b"\n"),self.data[:self.data.index(old)].count(b"\n"))

    def test_composed_compiler_recipe(self):
        from build_ffi_cohort import EXCLUSIVE_OPTIONS, transform
        from qualify_util_linux_exclusive import order
        from verify_unused_type_rebase import digest
        stages=order(None)
        changed,row=transform(self.path.parent,{self.path.name:digest(self.path)},None,stages)
        self.assertIn(self.path.name,changed)
        self.assertEqual(row["ffi_passes"][EXCLUSIVE_OPTIONS]["facts"]["raw_pointer_types_removed"],6)
        self.assertEqual(stages,row["ffi_order"])

    def test_unproven_callers_and_bounds(self):
        for data in (self.data+b"\nfn extra() { let _ = err_exclusive_options; }",
                     self.data+b"\n// another use of excl\n",
                     self.data.replace(b"let mut excl_st: [::core::ffi::c_int; 2]",b"let mut excl_st: [::core::ffi::c_int; 1]"),
                     self.data.replace(b"if *op != c",b"if *op == c")):
            self.assertIsNone(self.apply(data))


if __name__ == "__main__":
    unittest.main()
