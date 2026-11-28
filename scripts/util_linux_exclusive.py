"""Replace util-linux option-table walks on verified fixed arrays with typed Rust borrows."""
# SPDX-License-Identifier: GPL-2.0-or-later
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import digest
from prune_private_inlines import POINTER
from test_util_linux_exclusive import CANONICAL, HELPER, canonical
from verify_c_string_sources import syntax_tool

FUNCTION = b"err_exclusive_options"
PREFIX_HASH = "98901572e01bcbd67c433e5a288c57a0ed968c98ad3abdc520f04b72e003c648"
SUFFIX = b"\n                }\n                break;\n            }\n        }\n        e += 1;\n    }\n}"
CALL = re.compile(rb"\berr_exclusive_options\(\s*([a-zA-Z_]\w*),\s*(&raw const [a-zA-Z_]\w* as \*const option),"
                  rb"\s*&raw const (\w+) as \*const ul_excl_t,\s*&raw mut (\w+) as \*mut ::core::ffi::c_int,\s*\)")
WORDS = re.compile(rb"[A-Za-z_][A-Za-z_0-9]*")


def replace(data, start, end, helper):
    original = data[start:end]
    marker = b"                    let mut a:"
    pos = original.find(marker)
    if pos < 0 or not original.endswith(SUFFIX) or b"pub type ul_excl_t = [::core::ffi::c_int; 16];" not in data:
        return None
    prefix = original[:pos]
    opts = b"opts_0" if b"mut opts_0: *const option" in prefix else b"opts"
    status = b"status_0" if b"mut status_0: *mut" in prefix else b"status"
    normalized = prefix.replace(opts+b":",b"opts:").replace(status,b"status")
    if sha256(normalized).hexdigest() != PREFIX_HASH:
        return None
    # Account for every use of the private function in this module. Only direct
    # calls borrowing a fixed local group table and equally sized state array qualify.
    outside = data[:start] + data[end:]
    calls = list(CALL.finditer(outside))
    words = WORDS.findall(outside)
    if not calls or words.count(FUNCTION) != len(calls) or b"rustbox_exclusive_option" in data:
        return None
    names = {(m[3],m[4]) for m in calls}
    if len(names) != 1:
        return None
    table, states = names.pop()
    if words.count(table) != 1+len(calls) or words.count(states) != 1+len(calls):
        return None
    declaration = re.compile(rb"(?m)^( +)static mut "+table+rb": \[ul_excl_t; (\d+)\] = ")
    state_decl = re.compile(rb"(?m)^ +let mut "+states+rb": \[::core::ffi::c_int; (\d+)\] = ")
    groups, local = declaration.findall(outside), state_decl.findall(outside)
    if len(groups) != 1 or local != [groups[0][1]] or int(local[0]) < 1:
        return None
    diagnostic = original[pos:-len(SUFFIX)]
    prior = b"*"+status+b".offset(e as isize)"
    if diagnostic.count(prior)!=2 or diagnostic.count(b"errx(")!=1 or diagnostic.count(b"ul_get_longopt(")!=2:
        return None
    diagnostic = diagnostic.replace(prior,b"previous")
    if status in WORDS.findall(diagnostic) or b"excl" in WORDS.findall(diagnostic):
        return None
    diagnostic = re.sub(rb"(?m)^ {12}",b"",diagnostic)
    header = (b'#[inline]\nunsafe fn err_exclusive_options<const N: usize>(\n'
              b'    c: ::core::ffi::c_int,\n    ' + opts + b': *const option,\n'
              b'    groups: &[ul_excl_t; N],\n    states: &mut [::core::ffi::c_int; N],\n) {\n'
              b'    if let Some(previous) = rustbox_exclusive_option(c, groups, states) {\n')
    body = header + diagnostic + b"\n    }\n}"
    padding = original.count(b"\n") - body.count(b"\n")
    if padding < 0:
        raise ValueError("exclusive-option wrapper shifts neighboring source lines")
    result = data[:start]+body+b"\n"*padding+data[end:]+b"\n"+helper.strip()+b"\n"
    result = declaration.sub(lambda m:m[0].replace(b"static mut ",b"static ",1),result)
    result = CALL.sub(lambda m:m[0].replace(b"&raw const "+m[3]+b" as *const ul_excl_t",b"&"+m[3])
                                     .replace(b"&raw mut "+m[4]+b" as *mut ::core::ffi::c_int",b"&mut "+m[4]),result)
    gain = len(POINTER.findall(data))-len(POINTER.findall(result))
    if gain != 4+2*len(calls):
        raise ValueError("exclusive-option pointer recount differs from the two borrowed arrays and traversal")
    return result, dict(raw_pointer_types_removed=gain,calls=len(calls),groups=int(local[0]),
                        generated_prefix_sha256=sha256(prefix).hexdigest())


def substitute(crate,sources):
    canonical()
    helper = HELPER.read_bytes()
    changes, rows, by_hash = {}, {}, {}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        for name,h in sources.items():
            data = (crate/name).read_bytes()
            if b"fn err_exclusive_options(" not in data:
                continue
            if sha256(data).hexdigest()!=h:
                raise ValueError("util-linux compiler source changed")
            if h not in by_hash:
                (root/h).write_bytes(data)
            by_hash.setdefault(h,[]).append(name)
        if by_hash:
            tool = syntax_tool("pointer-functions")
        keys = sorted(by_hash)
        for off in range(0,len(keys),24):
            group = keys[off:off+24]
            functions = json.loads(subprocess.check_output([tool,root],input=json.dumps(group).encode()))
            if set(functions)!=set(group):
                raise ValueError("incomplete util-linux Rust syntax inventory")
            for h in group:
                spans = [(a,b) for n,a,b,*_ in functions[h] if n=="err_exclusive_options"]
                if len(spans)!=1:
                    continue
                found = replace((root/h).read_bytes(),*spans[0],helper)
                if found:
                    for name in by_hash[h]:
                        changes[name],rows[name]=found
    return changes, dict(modules=rows,canonical_sha256=CANONICAL,helper_sha256=digest(HELPER),
                         raw_pointer_types_removed=sum(row["raw_pointer_types_removed"] for row in rows.values()))
