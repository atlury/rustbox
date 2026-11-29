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
    "acl-2.4.0": ("acl", "libacl_2_4_0_normalized_audit.a"),
    "attr-2.6.0": ("attr", "libattr_2_6_0_normalized_audit.a"),
    "bc-1.08.2": ("bc", "libbc_1_08_2_normalized_audit.a"),
    "curl-8.23.0": ("curl", "libcurl_8_23_0_normalized_audit.a"),
    "diffutils-3.12": ("diffutils", "libdiffutils_3_12_normalized_audit.a"),
    "file-5.48": ("file", "libfile_5_48_normalized_audit.a"),
    "findutils-4.10.0": ("findutils", "libfindutils_4_10_0_combined.a"),
    "flex-2.6.4": ("flex", "libflex_2_6_4_normalized_audit.a"),
    "gawk-5.4.0": ("gawk", "libgawk_5_4_0_core.a"),
    "grep-3.12": ("grep", "libgrep_3_12_normalized_audit.a"),
    "gzip-1.14": ("gzip", "libgzip_1_14_reachable_audit.a"),
    "kmod-34.3": ("kmod", "libkmod_34_3_normalized_audit.a"),
    "less-710": ("less", "libless_710_normalized_audit.a"),
    "lz4-1.11.1": ("lz4", "liblz4_1_11_1_normalized_audit.a"),
    "ncurses-6.6": ("ncurses", "libncurses_6_6_normalized_audit.a"),
    "patch-2.8": ("patch", "libpatch_2_8_normalized_audit.a"),
    "procps-ng-4.0.7": ("procps", "libprocps_ng_4_0_7_normalized_audit.a"),
    "sed-4.10": ("sed", "libsed_4_10_normalized_audit.a"),
    "shadow-4.20.4": ("shadow", "libshadow_4_20_4_normalized_audit.a"),
    "tar-1.35": ("tar", "libtar_1_35_normalized_audit.a"),
    "xz-5.8.4": ("xz", "libxz_5_8_4_normalized_audit.a"),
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
            if packages and not parent:
                continue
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
