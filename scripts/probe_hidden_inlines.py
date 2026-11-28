"""Diagnose single-use private inline identifiers whose leading underscore suppresses rustc's lint."""
# SPDX-License-Identifier: 0BSD
from contextlib import ExitStack
from hashlib import sha256
import json
import re
import subprocess

from build_closed_inlines import SCANNER
from check_e2fsprogs_dirhash_arrays import source_list_digest
from prune_private_inlines import POINTER
from verify_c_string_sources import syntax_tool

HEADER = re.compile(rb'#\[inline\]\s+(?:unsafe\s+)?(?:extern\s+"C"\s+)?fn\s+(_[A-Za-z0-9_]+)\s*\(')


def diagnostic_alias(data, name, start, end, referenced):
    if referenced or not name.startswith("_"):
        return None
    span = data[start:end]
    header = HEADER.match(span)
    if not header or header[1].decode() != name or not POINTER.search(span):
        return None
    # Only edit the declaration. A string, attribute, macro token or any
    # second spelling in the module excludes the name as well.
    if data.count(header[1]) != 1:
        return None
    replacement = "q" + name[1:]
    if replacement.encode() in data:
        return None
    return replacement, start + header.start(1)


def candidates(crate, sources):
    files = {name: None for name in sources if HEADER.search((crate / name).read_bytes())}
    if not files:
        return {}
    scan = json.loads(subprocess.check_output([syntax_tool(SCANNER), crate], input=json.dumps(files).encode()))
    selected = {}
    for module, helpers in scan.items():
        data = (crate / module).read_bytes()
        aliases = {}
        for name, ((start, end), referenced) in helpers.items():
            candidate = diagnostic_alias(data, name, start, end, referenced)
            if candidate is None:
                continue
            replacement, offset = candidate
            aliases[replacement] = (name, offset)
        if aliases:
            selected[module] = aliases
    return selected


def diagnose(crate, sources, collector, recorded_sites=None):
    aliases = candidates(crate, sources)
    projected = sources.copy()
    with ExitStack() as restore:
        for module, entries in aliases.items():
            path = crate / module
            original = path.read_bytes()
            if sha256(original).hexdigest() != sources[module]:
                raise ValueError(f"private diagnostic source changed in {module}")
            edited = bytearray(original)
            for alias, (name, offset) in entries.items():
                if original[offset:offset + len(name)] != name.encode():
                    raise ValueError(f"incorrect diagnostic identifier offset for {module}/{name}")
                edited[offset:offset+len(name)] = alias.encode()
            restore.callback(path.write_bytes, original)
            path.write_bytes(edited)
            projected[module] = sha256(edited).hexdigest()
        if recorded_sites is None:
            sites = collector(crate, projected)
            for module, entries in aliases.items():
                module_sites = sites.get(module, {})
                for alias, (name, offset) in entries.items():
                    if name in module_sites:
                        raise ValueError(f"unexpected original identifier in diagnostic overlay for {module}/{name}")
                    if alias in module_sites:
                        if module_sites.pop(alias) != offset:
                            raise ValueError(f"compiler reported an unexpected renamed declaration for {module}/{name}")
                        module_sites[name] = offset
        else:
            sites = recorded_sites
    return sites, dict(candidate_identifiers=sum(map(len, aliases.values())),
                       source_sha256=source_list_digest(projected),
                       rename_map_sha256=sha256(json.dumps(aliases, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
