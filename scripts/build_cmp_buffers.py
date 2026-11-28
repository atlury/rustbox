#!/usr/bin/env python3
"""Use the initialized part of each GNU cmp input buffer for comparison and line counting."""
# SPDX-License-Identifier: GPL-3.0-or-later
from hashlib import sha256
from check_cargo_private_inlines import ROOT, digest
from prune_private_inlines import POINTER

MODULE = "src/normalized_source/src/cmp.rs"
CANONICAL = ROOT / "work/upstream/diffutils-3.12/src/cmp.c"
HELPER = ROOT / "compat/diffutils/cmp_buffers.rs"


def substitute(crate, sources):
    path = crate / MODULE
    if digest(path) != sources[MODULE] or digest(CANONICAL) != "9fc2b64cecfaa008fde27ec0ee177b8a17ac3b05d851e06e40f6db62e276d42c":
        raise ValueError("unrecognized selected cmp module or canonical GNU source")
    source = path.read_bytes()
    start = source.index(b'unsafe extern "C" fn cmp()')
    old_helpers = source.index(b'unsafe extern "C" fn block_compare(', start)
    end = source.index(b'unsafe extern "C" fn sprintc(', old_helpers)
    if sha256(source[start:end]).hexdigest() != "070a7182818ef4df1ecb9cea7654b034c78026c2c27d61298e99e933eb481bc2":
        raise ValueError("unrecognized GNU cmp caller or sentinel loops")
    caller = source[start:old_helpers]
    buffers = caller.index(b'    let mut buffer0:')
    options = caller.index(b'    let mut offset_width:', buffers)
    caller = caller[:buffers] + b"""    let buf0 = buffer[0].cast::<::core::ffi::c_char>();
    let buf1 = buffer[1].cast::<::core::ffi::c_char>();
""" + caller[options:]
    diff = caller.index(b'        let mut first_diff: idx_t')
    after = caller.index(b'        byte_number =', diff)
    caller = caller[:diff] + b"""        // block_read initialized at least smaller bytes in both allocated buffers.
        let left = unsafe { core::slice::from_raw_parts(buf0.cast::<u8>(), smaller as usize) };
        let right = unsafe { core::slice::from_raw_parts(buf1.cast::<u8>(), smaller as usize) };
        let mut first_diff = cmp_first_difference(left, right) as idx_t;
""" + caller[after:]
    lines = caller.index(b'            line_number =', diff)
    after = caller.index(b'        }', lines)
    caller = caller[:lines] + b"""            let prefix = &left[..first_diff as usize];
            line_number += cmp_prefix_newlines(prefix) as intmax_t;
            at_line_start = prefix.last() == Some(&b'\\n');
""" + caller[after:]
    for var, view in ((b"buf0", b"left"), (b"buf1", b"right")):
        access = b"*" + var + b"\n                            .offset(first_diff as isize) as ::core::ffi::c_uchar"
        if caller.count(access) != 2:
            raise ValueError("unexpected GNU cmp byte-reporting sites")
        caller = caller.replace(access, view + b"[first_diff as usize]")
    result = source[:start] + caller + HELPER.read_bytes() + source[end:]
    return {MODULE: result}, dict(raw_pointer_types_removed=len(POINTER.findall(source)) - len(POINTER.findall(result)),
                                  pointer_offsets_removed=source.count(b".offset(") - result.count(b".offset("),
                                  canonical_sha256=digest(CANONICAL), helper_sha256=digest(HELPER))
