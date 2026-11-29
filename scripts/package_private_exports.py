"""Remove source-closed private definitions whose sections the audited multicall linker discarded."""
# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path

from build_e2fsprogs_private_exports import source_edits
from check_e2fsprogs_dirhash_arrays import source_list_digest
from private_export_groups import PACKAGE_ARCHIVES, private_namespace
from verify_unused_type_rebase import ROOT, digest, read

PASS = "package-private-exports"
INVENTORY = ROOT / "evidence/package-private-export-candidates.json"


def substitute(crate, sources):
    fingerprint = source_list_digest(sources)
    hits = [(key, r) for key, r in read(INVENTORY)["archives"].items() if r["compiler_sources_sha256"] == fingerprint]
    if len(hits) != 1:
        raise ValueError("expected one independently measured package compiler source")
    key, row = hits[0]
    edits, removed = source_edits(crate, sources, None, row["functions"], exact=True)
    if row["pointer_types"] != sum(f["pointer_types"] for f in removed.values()):
        raise ValueError("private function source count differs from the closed group")
    return edits, dict(archive=key, removed_functions=sorted(removed), inventory_sha256=digest(INVENTORY),
                       raw_pointer_types_removed=row["pointer_types"])


def qualified_namespace(release, key, receipt, adapter):
    row = receipt
    while row and PASS not in row.get("ffi_passes", {}):
        row = row.get("ffi_parent") or row.get("closed_inline_parent") or row.get("foreign_declaration_parent")
    if row is None:
        return adapter
    nomination = read(INVENTORY)["archives"][key]
    stage = row["ffi_passes"][PASS]
    facts = stage["facts"]
    ns = private_namespace(release, key, PACKAGE_ARCHIVES)
    if (ns is None or ns[0] != nomination["family"] or facts["archive"] != key or facts["inventory_sha256"] != digest(INVENTORY)
            or stage["before"] != nomination["compiler_sources_sha256"] or row["ffi_parent"]["candidate_sha256"] != nomination["archive_sha256"]
            or facts["removed_functions"] != sorted(nomination["functions"]) or not set(facts["removed_functions"]) <= ns[3]
            or facts["raw_pointer_types_removed"] != nomination["pointer_types"]):
        raise ValueError("archive namespace changes do not match the verified map and compiler inputs")
    name = ns[0] + "_namespaced_symbols"
    expected = sorted(ns[3] - nomination["functions"].keys())

    def namespace(path, residues, original, work):
        checksum = digest(path)
        if checksum == receipt["candidate_sha256"] and checksum != receipt["control_sha256"]:
            original = dict(original, **{name: expected})
        return adapter(path, residues, original, work)
    return namespace
