"""Remove source-closed private definitions whose sections the audited multicall linker discarded."""
# SPDX-License-Identifier: GPL-3.0-or-later

from build_e2fsprogs_private_exports import source_edits
from check_e2fsprogs_dirhash_arrays import source_list_digest
from private_export_groups import PACKAGE_ARCHIVES, private_namespace
from verify_unused_type_rebase import ROOT, digest, read

PASS = "package-private-exports"
INVENTORY = ROOT / "evidence/package-private-export-candidates.json"


ADDITIONAL_INVENTORIES = (
    ROOT / "evidence/package-private-export-candidates-bc-file-gzip-kmod-xz.json",
    ROOT / "evidence/package-private-export-candidates-procps.json",
    ROOT / "evidence/package-private-export-candidates-flex.json",
    ROOT / "evidence/package-private-export-candidates-shadow-lz4-refresh.json",
    ROOT / "evidence/package-private-export-candidates-flex-refresh.json",
)


def measured_source(fingerprint, *, key=None, archive_hash=None, inventory_hash=None):
    matches = []
    for inventory in (INVENTORY, *ADDITIONAL_INVENTORIES):
        checksum = digest(inventory)
        if inventory_hash is not None and checksum != inventory_hash:
            continue
        for archive, row in read(inventory)["archives"].items():
            if ((key is None or archive == key) and row["compiler_sources_sha256"] == fingerprint
                    and (archive_hash is None or row["archive_sha256"] == archive_hash)):
                matches.append((archive, row, checksum))
    if len(matches) != 1:
        raise ValueError("expected one measured package archive and compiler source")
    return matches[0]


def substitute(crate, sources):
    key, row, checksum = measured_source(source_list_digest(sources))
    edits, removed = source_edits(crate, sources, None, row["functions"], exact=True)
    if row["pointer_types"] != sum(f["pointer_types"] for f in removed.values()):
        raise ValueError("private function source count differs from the closed group")
    return edits, dict(archive=key, removed_functions=sorted(removed), inventory_sha256=checksum,
                       raw_pointer_types_removed=row["pointer_types"])


def qualified_namespace(release, key, receipt, adapter):
    row = receipt
    removed = set()
    while row:
        stage = row.get("ffi_passes", {}).get(PASS)
        if stage:
            facts = stage["facts"]
            _, nomination, _ = measured_source(stage["before"], key=key,
                archive_hash=row["ffi_parent"]["candidate_sha256"], inventory_hash=facts["inventory_sha256"])
            ns = private_namespace(release, key, PACKAGE_ARCHIVES)
            functions = nomination["functions"].keys()
            if (ns is None or ns[0] != nomination["family"] or facts["archive"] != key
                    or facts["removed_functions"] != sorted(functions) or not functions <= ns[3]
                    or removed.intersection(functions) or facts["raw_pointer_types_removed"] != nomination["pointer_types"]):
                raise ValueError("archive namespace changes do not match the verified map and compiler inputs")
            removed.update(functions)
        row = row.get("ffi_parent") or row.get("closed_inline_parent") or row.get("foreign_declaration_parent")
    if not removed:
        return adapter
    name = PACKAGE_ARCHIVES[key.split("/")[2]][0] + "_namespaced_symbols"
    expected = sorted(set(release[name]) - removed)

    def namespace(path, residues, original, work):
        checksum = digest(path)
        if checksum == receipt["candidate_sha256"] and checksum != receipt["control_sha256"]:
            original = dict(original, **{name: expected})
        return adapter(path, residues, original, work)
    return namespace
