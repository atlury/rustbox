"""Reproduce the GNU M4, pkgconf and Procps archive positions in the production linker command."""
# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import shutil

from check_cargo_private_inlines import ROOT, digest
from grouped_small_batches import check_runtime_members
from link_rustbox_multicall import namespace_m4_support, namespace_procps_library


def archive_key(release, package, name):
    key, = (Path(k) for k in release["source_library_sha256"]
            if Path(k).parts[:3] == ("work", "analysis", package) and Path(k).name == name)
    return key


def m4_inputs(path, residues, release, stage):
    support = Path("/rustbox-m4/normalized-clang/lib/libm4.a")
    if residues or digest(support) != release["source_library_sha256"][str(support)]:
        raise ValueError("GNU M4 support archive differs from the production control")
    archive, obj, symbols = namespace_m4_support(path, support, stage)
    if symbols != release["m4_namespaced_support_symbols"]:
        raise ValueError("GNU M4 private support symbols changed")
    return archive, [obj]


def pkgconf_inputs(path, residues, release, stage):
    key = archive_key(release, "pkgconf-3.0.11", path.name)
    if residues:
        raise ValueError("unexpected pkgconf C boundary objects")
    slot = stage / key
    slot.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, slot)
    return slot, []


def procps_inputs(path, residues, release, stage):
    original = ROOT / archive_key(release, "procps-ng-4.0.7", path.name)
    if residues or digest(original) != release["source_library_sha256"][str(original.relative_to(ROOT))]:
        raise ValueError("unexpected original Procps archive or C objects")
    if not original.samefile(path):
        members = set(release["shadow_coalesced_runtime_members"])
        for shared in release["e2fsprogs_coalesced_runtime_members"].values():
            members.update(shared)
        check_runtime_members(original, path, sorted(members))
    archive, symbols = namespace_procps_library(path, stage)
    if symbols != release["procps_namespaced_symbols"]:
        raise ValueError("Procps private symbols differ from the control")
    return archive, []
