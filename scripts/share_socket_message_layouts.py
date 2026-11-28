#!/usr/bin/env python3
"""Keep a single socket message and vector layout across compatible translated Linux modules."""
# SPDX-License-Identifier: 0BSD
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import re

from prune_private_inlines import POINTER
from rank_leaf_c_layouts import STRUCT
from share_stdio_layout import provider_namespace

HEADER = "msghdr"
VECTOR = "iovec"
PINS = {HEADER: "0c24bb4943b4f880726414c0d39087fed94492bea120564275aeedc54befb6d5",
        VECTOR: "b4acd6a15dacbd7df8746ffb36c61ee662dc4c89916cee19302c201cbe64c257"}
IMPORT = re.compile(rb"^pub use (crate(?:::[A-Za-z_][A-Za-z0-9_]*)+)::iovec;$", re.M)
SIZE = b"pub type size_t = usize;"
LENGTHS = (b"pub type socklen_t = __socklen_t;", b"pub type __socklen_t = ::core::ffi::c_uint;")


def plain_alias(data, declaration):
    prefix = declaration.split(b" = ", 1)[0]
    rows = list(re.finditer(rb"^" + re.escape(prefix) + rb"\b[^\n]*$", data, re.M))
    return len(rows) == 1 and rows[0][0] == declaration and not data[:rows[0].start()].rstrip().endswith(b"]")


def definitions(data):
    if b"pub struct iovec {" not in data and b"pub struct msghdr {" not in data:
        return {}
    matches = {}
    for m in STRUCT.finditer(data):
        name = m[1].decode()
        if name not in PINS:
            continue
        size_types = (SIZE, *LENGTHS) if name == HEADER else (SIZE,)
        if (sha256(m[0]).hexdigest() != PINS[name] or data[:m.start()].rstrip().endswith(b"]")
                or data.count(b"pub struct " + m[1] + b" {") != 1 or any(
                    not plain_alias(data, alias) for alias in size_types)):
            continue
        matches[name] = m
    return matches


def module_namespace(root, module):
    path = provider_namespace(root, Path(module))
    parts = path.with_suffix("").parts
    if path.suffix != ".rs" or not all(re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", part) for part in parts):
        raise ValueError(f"unexpected Rust provider module {path}")
    return "crate::" + "::".join(parts)


def substitute(crate, sources):
    roots = {}
    groups = defaultdict(list)
    definitions_by_module = {}
    namespace_by_module = {}
    for module, checksum in sorted(sources.items()):
        data = (crate / module).read_bytes()
        if sha256(data).hexdigest() != checksum:
            raise ValueError("unexpected socket layout compiler input")
        found = definitions(data)
        if not found:
            continue
        ns = module_namespace(crate / "lib.rs", module)
        namespace_by_module[module] = ns
        if VECTOR in found:
            if ns in roots:
                raise ValueError("duplicate vector provider module")
            roots[ns] = module
        definitions_by_module[module] = found
        if HEADER in found:
            imports = IMPORT.findall(data)
            if VECTOR in found and not imports:
                groups[None].append(module)
            elif VECTOR not in found and len(imports) == 1:
                groups[imports[0].decode()].append(module)
    # The generated leaves can already re-export an iovec from an earlier
    # layout pass. Keep that provider, and leave unrelated import groups separate.
    known = sorted(k for k in groups if k is not None and k in roots)
    locals_ = groups.pop(None, [])
    if locals_:
        provider = known[0] if len(known) == 1 else namespace_by_module[locals_[0]]
        groups[provider].extend(locals_)
    changes, receipts = {}, []
    for provider, modules in sorted(groups.items()):
        if len(modules) < 2 or provider not in roots:
            continue
        modules = sorted(modules)
        owner = modules[0]
        head_ns = namespace_by_module[owner]
        delta = 0
        for module in modules:
            edits = []
            matches = definitions_by_module[module]
            if module != owner:
                edits.append((matches[HEADER], head_ns, HEADER))
            if VECTOR in matches and module != roots[provider]:
                edits.append((matches[VECTOR], provider, VECTOR))
            if edits:
                before = data = (crate / module).read_bytes()
                for match, ns, name in sorted(edits, key=lambda v:-v[0].start()):
                    text = f"pub use {ns}::{name};".encode() + b"\n" * match[0].count(b"\n")
                    data = data[:match.start()] + text + data[match.end():]
                changes[module] = data
                delta += len(POINTER.findall(before)) - len(POINTER.findall(data))
        expected = 3*(len(modules)-1) + sum(VECTOR in definitions_by_module[m] and m != roots[provider] for m in modules)
        if delta != expected:
            raise ValueError("socket layout source delta differs from independent field count")
        receipts.append(dict(header_provider=owner, vector_provider=roots[provider], modules=modules, pointer_types_removed=delta))
    return changes, dict(declaration_sha256=PINS, groups=receipts, raw_pointer_types_removed=sum(r["pointer_types_removed"] for r in receipts))
