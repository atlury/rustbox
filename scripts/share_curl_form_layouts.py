#!/usr/bin/env python3
"""Share libcurl's public form and header-list types in its translated Rust modules."""
# SPDX-License-Identifier: curl
from collections import defaultdict
from hashlib import sha256
import re

from check_cargo_private_inlines import ROOT, digest
from prune_private_inlines import POINTER
from rank_leaf_c_layouts import STRUCT
from share_socket_message_layouts import module_namespace, plain_alias

FORM = "curl_httppost"
LIST = "curl_slist"
PINS = {
    FORM: "5f9faaac2d8dca5d5b3e8984e1c18b8115080b16247708422b5593532ee01501",
    LIST: "500bb34fbc910e9ff6c5a9a1cf2a05010c560b6c384197c631b17a0b087b15ac",
}
HEADERS = {
    "curl.h": "ad8989a81e79b407355e14d673410d51420bfec48287f4b890d0b211d9235ec3",
    "system.h": "edb2c507a084448a5e3c7e2b9c65c408e22ffeaca5ab0c1ee2e76d82a21113fa",
}
OFF_T = b"pub type curl_off_t = ::core::ffi::c_long;"
LIST_IMPORT = re.compile(rb"^pub use (crate(?:::[A-Za-z_][A-Za-z0-9_]*)+)::curl_slist;$", re.M)


def declarations(data):
    matches = {}
    if b"pub struct curl_slist {" not in data and b"pub struct curl_httppost {" not in data:
        return matches
    for record in STRUCT.finditer(data):
        name = record[1].decode()
        if name not in PINS or sha256(record[0]).hexdigest() != PINS[name]:
            continue
        if (data[:record.start()].rstrip().endswith(b"]") or data.count(b"pub struct " + record[1] + b" {") != 1
                or (name == FORM and not plain_alias(data, OFF_T))):
            continue
        matches[name] = record
    return matches


def substitute(crate, sources):
    headers = ROOT / "work/upstream/curl-8.23.0/include/curl"
    if any(digest(headers / name) != value for name, value in HEADERS.items()):
        raise ValueError("libcurl public headers differ from the measured ABI")
    lists, forms, matches, namespaces = {}, defaultdict(list), {}, {}
    for module, checksum in sorted(sources.items()):
        data = (crate / module).read_bytes()
        if sha256(data).hexdigest() != checksum:
            raise ValueError(f"libcurl compiler source changed in {module}")
        found = declarations(data)
        if not found:
            continue
        ns = module_namespace(crate / "lib.rs", module)
        namespaces[module] = ns
        matches[module] = found
        imports = list(LIST_IMPORT.finditer(data))
        if LIST in found and not imports:
            if ns in lists:
                raise ValueError(f"ambiguous list owner in {module}")
            lists[ns] = module
            if FORM in found:
                forms[None].append(module)
        elif FORM in found and len(imports) == 1 and not data[:imports[0].start()].rstrip().endswith(b"]"):
            forms[imports[0][1].decode()].append(module)
    locals_ = forms.pop(None, [])
    if locals_:
        # Keep an existing shared curl_slist when it serves the form modules.
        imported = sorted(forms.keys() & lists.keys())
        owner = imported[0] if len(imported) == 1 else namespaces[locals_[0]]
        forms[owner].extend(locals_)
    changes, groups = {}, []
    for list_ns, modules in sorted(forms.items()):
        if list_ns not in lists or len(modules) < 2:
            continue
        modules.sort()
        owner = modules[0]
        removed = 0
        for module in modules:
            spans = []
            if module != owner:
                spans.append((matches[module][FORM], namespaces[owner], FORM))
            if LIST in matches[module] and module != lists[list_ns]:
                spans.append((matches[module][LIST], list_ns, LIST))
            if not spans:
                continue
            before = data = (crate / module).read_bytes()
            for span, provider, name in sorted(spans, key=lambda edit: -edit[0].start()):
                replacement = f"pub use {provider}::{name};".encode() + b"\n" * span[0].count(b"\n")
                data = data[:span.start()] + replacement + data[span.end():]
            delta = len(POINTER.findall(before)) - len(POINTER.findall(data))
            if delta != sum(9 if name == FORM else 2 for _, _, name in spans):
                raise ValueError("libcurl form layout field count differs from the source recount")
            changes[module] = data
            removed += delta
        groups.append(dict(form_provider=owner, list_provider=lists[list_ns], modules=modules, pointer_types_removed=removed))
    return changes, dict(public_headers=HEADERS, declaration_sha256=PINS, groups=groups,
                         raw_pointer_types_removed=sum(row["pointer_types_removed"] for row in groups))
