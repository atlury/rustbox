#!/usr/bin/env python3
"""Exercise expression boundaries and shared extern references during ctype replacement."""
# SPDX-License-Identifier: 0BSD
from hashlib import sha256
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from glibc_ctype_values import CASE_BLOCK, case_block, inspect, remove_unused_getters, syntax

I = b"::core::ffi::c_int"
B = b"::core::ffi::c_uchar"
U = b"::core::ffi::c_ushort"
flags = b"const _ISblank: u16 = 1;"
mask = b"*(*__ctype_b_loc()).offset(*p as " + B + b" as " + I + b" as isize) as " + I + b" & _ISblank as " + I + b" as " + U + b" as " + I
block = CASE_BLOCK.replace(b"TYPE", B).replace(b"NAME", b"tolower").replace(b"VALUE", b"*p as " + I)
assert case_block(block) is not None
for bad in (block.replace(b"*p as", b"*next() as"), block.replace(b"> 255", b"> 254"), block.replace(b"-(", b"+(")):
    assert case_block(bad) is None

def body(expr, decl=flags):
    return decl + b"\nunsafe fn f(p: *const u8) -> i32 { " + expr + b" }"

cases = [(body(mask), 1), (body(b"1 + " + mask), 0), (body(mask, flags.replace(b"= 1", b"= 2")), 0),
         (body(mask.replace(b"*p as", b"*next() as")), 0), (body(b"3 * (" + mask + b")"), 1),
         (body(block), 1), (body(b"0 /* " + mask + b" */"), 0)]
sources = {sha256(data).hexdigest(): data for data, _ in cases}
spans = syntax(sources)
for data, count in cases:
    assert len(inspect(data, spans[sha256(data).hexdigest()])) == count, data

decl = b'extern "C" {\n    pub(crate) fn __ctype_b_loc() -> *mut *const ' + U + b';\n}'
use = b'use crate::provider::__ctype_b_loc;'
def prune(files):
    original = files.copy()
    return remove_unused_getters(files, original, syntax({sha256(d).hexdigest():d for d in files.values()}))


for extra in (b'fn other() { unsafe { __ctype_b_loc(); } }', b'pub use crate::provider::__ctype_b_loc;',
              b'#[cfg(target_os = "linux")] use crate::provider::__ctype_b_loc;',
              b'const MESSAGE: &str = "use crate::provider::__ctype_b_loc;";',
              b'#[cfg(target_os = "linux")] extern "C" {\n    fn __ctype_b_loc() -> *mut *const ::core::ffi::c_ushort;\n}'):
    originals = dict(provider=decl, consumer=use, other=extra)
    files = originals.copy()
    assert not prune(files) and files == originals
files = dict(provider=decl, consumer=use)
assert prune(files) == {'provider': 2} and all(b'__ctype_b_loc' not in data for data in files.values())
