"""Find private functions whose only source references are inside one removable group."""
# SPDX-License-Identifier: GPL-3.0-or-later
from collections import Counter, defaultdict, deque
from hashlib import sha256
from pathlib import Path

from build_e2fsprogs_private_exports import HEADER, SPECIAL
from prune_private_inlines import POINTER

FAMILIES = {"iproute2-7.3.0":"iproute2", "e2fsprogs-1.47.4":"e2fsprogs", "inetutils-2.8":"inetutils"}


# Each package's production linker renames exports in this single translated archive.
PACKAGE_ARCHIVES = {
    "lz4-1.11.1": ("lz4", "liblz4_1_11_1_normalized_audit.a"),
    "ncurses-6.6": ("ncurses", "libncurses_6_6_normalized_audit.a"),
    "shadow-4.20.4": ("shadow", "libshadow_4_20_4_normalized_audit.a"),
    "zstd-1.5.7": ("zstd", "libzstd_1_5_7_normalized_audit.a"),
}


def private_namespace(release, key, packages=()):
    path = Path(key)
    package = path.parts[2]
    if packages:
        if package not in packages:
            return None
        family, archive = PACKAGE_ARCHIVES[package]
        if path.name != archive:
            return None
        exports = release[family + "_namespaced_symbols"]
        if not isinstance(exports, list) or not exports or len(exports) != len(set(exports)):
            raise ValueError(f"invalid production symbol inventory for {package}")
        return family, family, f"rustbox_{family}_private_", set(exports)
    family = FAMILIES.get(package)
    if not family or not path.name.startswith("lib") or not path.name.endswith("_audit.a"):
        return None
    engine = path.name[3:-len("_audit.a")]
    exports = release[family + "_namespaced_symbols"].get(engine)
    if exports:
        return family, engine, f"rustbox_{family}_{engine}_private_", set(exports)
    return None


def closed_names(references, bodies):
    """Prune callers reachable from outside the group, including their transitive callees."""
    inside = Counter()
    for uses in bodies.values():
        inside.update(uses)
    if any(inside[name] > references[name] for name in bodies):
        raise ValueError("overlapping function ranges or inconsistent crate-wide identifier census")
    pending = deque(name for name in bodies if inside[name] < references[name])
    live = set()
    while pending:
        caller = pending.popleft()
        if caller not in live:
            live.add(caller)
            pending.extend(name for name in bodies[caller] if name in bodies and name not in live)
    return bodies.keys() - live


class PrivateGroups:
    def __init__(self, release, physical, selected, symbols, discarded, packages=()):
        self.private = {}
        self.engines = {}
        self.sites = defaultdict(dict)
        self.uses = defaultdict(dict)
        self.ambiguous = defaultdict(set)
        for key, names in discarded.items():
            namespace = private_namespace(release, key, packages)
            if namespace is None:
                continue
            family, engine, prefix, exports = namespace
            parent = selected["archives"].get(key, {}).get("pilot", {})
            archive = parent.get("candidate_sha256", release["source_library_sha256"][key])
            if archive != physical[key]:
                continue
            prefix = prefix.encode()
            eligible = {name for name in names if name.decode() in exports and name not in symbols and prefix+name not in symbols}
            if eligible:
                self.private[key] = eligible
                self.engines[key] = dict(engine=engine, family=family, archive_sha256=archive)

    def observe(self, key, module, name, body, count, identifiers):
        if name not in self.private.get(key, ()):
            return
        if name in self.sites[key]:
            self.ambiguous[key].add(name)
        header = HEADER.match(body)
        if (not header or b"no_mangle" not in header[0] or SPECIAL.search(body,header.end())
                or not body.isascii() or len(POINTER.findall(body)) != count):
            return
        self.sites[key][name] = dict(module=module,function_sha256=sha256(body).hexdigest(),pointer_types=count)
        self.uses[key][name] = Counter(token for token in identifiers.findall(body) if token in self.private[key])

    def finish(self, references):
        archives = {}
        for key, sites in self.sites.items():
            bodies = {name:uses for name,uses in self.uses[key].items() if name not in self.ambiguous[key]}
            closed = closed_names(references[key], bodies)
            if not closed:
                continue
            functions = {n.decode():dict(sites[n], identifier_uses=references[key][n],
                         # Retain the validated spelling counts for independent source replay.
                         group_references={t.decode():c for t,c in sorted(bodies[n].items()) if t in closed})
                         for n in sorted(closed)}
            archives[key] = dict(self.engines[key], functions=functions, pointer_types=sum(sites[n]["pointer_types"] for n in closed),
                                 additional_to_isolated=sum(sites[n]["pointer_types"] for n in closed if references[key][n]>1))
        return archives
