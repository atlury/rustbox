#!/usr/bin/env python3
"""Replace the byte traversal in GNU Coreutils option highlighting on reviewed compiler inputs."""
# SPDX-License-Identifier: GPL-3.0-or-later
from hashlib import sha256
import json
import re
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import digest
from prune_private_inlines import POINTER
from test_coreutils_option_bounds import CANONICAL, HELPER, canonical
from verify_c_string_sources import syntax_tool

MARKER = b'unsafe extern "C" fn oputs_('
# Reviewed compiler expansions differ in the temporary name and whether the
# two delimiter literals have already been rewritten to native C strings.
TEMPORARY = re.compile(rb"\bfresh[0-9]+\b")
TEMPLATES = {
    "41420a54b8d31d32afdcdbb77ab89e5e2f7ee0dc344e247b6c939b4b29252419",
    "868fce0d3c08bf1ecf289e008b74ad94b6db8ce836fe5bdbee758f9c51b89916",
}
BRIDGE = b"""
    let rustbox_option = unsafe { ::core::ffi::CStr::from_ptr(option) };
    let (rustbox_first, rustbox_start, anchor_len, rustbox_desc) =
        rustbox_option_bounds(rustbox_option.to_bytes(), |b| unsafe {
            *(*__ctype_b_loc()).offset(b as ::core::ffi::c_char as isize) & (_ISspace as u16) != 0
        });
    let rustbox_nul = rustbox_option.to_bytes_with_nul();
    let first_word = rustbox_nul[rustbox_first..].as_ptr().cast::<::core::ffi::c_char>();
    let option_text = rustbox_nul[rustbox_start..].as_ptr().cast::<::core::ffi::c_char>();
    let desc_text = rustbox_nul[rustbox_desc..].as_ptr().cast::<::core::ffi::c_char>();"""
DISTANCES = {
    b"first_word.offset_from(option) as ::core::ffi::c_long as size_t": b"rustbox_first",
    b"desc_text.offset_from(first_word) as ::core::ffi::c_long as size_t": b"(rustbox_desc - rustbox_first)",
}


def replace(body, helper):
    start = body.find(b"    let mut double_space:")
    end = body.find(b"\n    if 0 != 0", start)
    if start < 0 or end < 0:
        return None
    region = body[start:end]
    key = sha256(region).hexdigest()
    variables = TEMPORARY.findall(region)
    if len(variables) != 2 or variables[0] != variables[1]:
        return None
    if sha256(TEMPORARY.sub(b"fresh", region)).hexdigest() not in TEMPLATES:
        return None
    if b"rustbox_option_bounds" in body or POINTER.search(helper) or POINTER.search(BRIDGE):
        raise ValueError("unexpected identifier or raw-pointer type in the bounded traversal")
    nested = b"\n".join(b"    " + line for line in helper.strip().splitlines())
    new = nested + BRIDGE
    padding = region.count(b"\n") - new.count(b"\n")
    if padding < 0:
        raise ValueError("bounded option traversal changes downstream source lines")
    tail = body[end:]
    for expression, distance in DISTANCES.items():
        if expression not in tail:
            raise ValueError("unrecognized option write length")
        tail = tail.replace(expression, distance)
    if b"offset_from(" in tail:
        raise ValueError("unreviewed pointer distance in option output")
    result = body[:start] + new + b"\n" * padding + tail
    return result, dict(region_sha256=key, pointer_types=len(POINTER.findall(body)) - len(POINTER.findall(result)))


def substitute(crate, sources):
    canonical()
    helper = HELPER.read_bytes()
    changed, facts, modules = {}, {}, {}
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for module, key in sources.items():
            data = (crate / module).read_bytes()
            if MARKER not in data:
                continue
            if sha256(data).hexdigest() != key:
                raise ValueError("GNU Coreutils option compiler source changed")
            (folder/key).write_bytes(data)
            modules.setdefault(key, []).append(module)
        if modules:
            tool = syntax_tool("pointer-functions")
        keys = sorted(modules)
        for at in range(0,len(keys),24):
            group = keys[at:at+24]
            results = json.loads(subprocess.check_output([tool,folder],input=json.dumps(group).encode()))
            if set(results) != set(group):
                raise ValueError("incomplete option-function source scan")
            for key, rows in results.items():
                spans = [(start,end) for name,start,end,*_ in rows if name=="oputs_"]
                if len(spans) != 1:
                    raise ValueError("expected one generated option formatter")
                start,end = spans[0]
                data = (folder/key).read_bytes()
                candidate = replace(data[start:end],helper)
                if candidate is None:
                    continue
                code, info = candidate
                for module in modules[key]:
                    changed[module] = data[:start] + code + data[end:]
                    facts[module] = info
    return changed, dict(modules=facts, helper_sha256=digest(HELPER), canonical_sha256=CANONICAL,
                         raw_pointer_types_removed=sum(r["pointer_types"] for r in facts.values()))
