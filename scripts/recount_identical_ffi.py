#!/usr/bin/env python3
"""Recount FFI cleanups whose complete archive bytes match a previously selected multicall."""
# SPDX-License-Identifier: 0BSD
import argparse
import re
from pathlib import Path
from tempfile import TemporaryDirectory

from audit_linked_pointers import measure
from build_ffi_cohort import (BOUNDED_CMSG, E2FS_ACL, E2FS_DIRENT_TAIL, E2FS_OS_NAMES, E2FS_XATTR_ENTRIES,
                              EXCLUSIVE_OPTIONS, HELP_NODES, INETUTILS_USAGE, OPTION_BOUNDS)
from build_scalar_alias_chains import receipt_scanner
from cargo_source_parent import compiler_layers
from check_e2fsprogs_dirhash_arrays import source_list_digest
from qualify_projected_archives import checked_executable
from qualify_unused_type_batch import plan
from verify_unused_type_rebase import ROOT, digest, read, write_result


def projected_commands(control, previous, projection, tested_control, tested_selection, tested, elf):
    inputs, commands = checked_executable(tested_control, tested_selection, tested, elf)
    witness = read(projection)
    release = read(control)
    original = read(previous)
    if (witness["projected_control_sha256"] != digest(control)
            or witness["counts"] != original["counts"]
            or witness["candidate_binary_sha256"] != digest(elf)
            or witness["canonical_comparisons"] != commands["comparisons"]
            or witness["tested_control_sha256"] != digest(tested_control)
            or witness["tested_selection_sha256"] != digest(tested_selection)
            or witness["tested_link_evidence_sha256"] != digest(tested)
            or set(witness["rebuilt_archives"]) != set(inputs)
            or set(original["archives"]) != set(inputs) | set(witness["identical_foreign_archives"])
            or release["source_library_sha256"] != read(tested_control)["source_library_sha256"]):
        raise ValueError("projection differs from the requested executable or compiler inputs")
    for key, item in original["archives"].items():
        control_hash = release["source_library_sha256"][key]
        expected = inputs.get(key, {}).get("pilot", {}).get("candidate_sha256", control_hash)
        if item["pilot"]["control_sha256"] != control_hash or item["pilot"]["candidate_sha256"] != expected:
            raise ValueError(f"projected archive differs from the physical link for {key}")
    return commands


def matching_link_inputs(release, selected, physical):
    """Require the complete replacement set to resolve to the tested link's archive bytes."""
    for key in selected.keys() | physical.keys():
        original = release["source_library_sha256"][key]
        def effective_hash(entries):
            if key not in entries:
                return original
            row = entries[key]["pilot"]
            if row["archive"] != key or row["control_sha256"] != original:
                raise ValueError(f"compiler receipt belongs to a different archive for {key}")
            return row["candidate_sha256"]
        if effective_hash(selected) != effective_hash(physical):
            raise ValueError(f"compiler-selected archive differs from the canonical-tested link for {key}")


def supports_replay(row):
    fields = ("ffi_passes", "selected_closed_inlines", "private_c_helper_scanner_sha256", "foreign_declarations",
              "ranges", "removed_declarations", "variadic_scanner_sha256", "selected_foreign_declarations")
    return receipt_scanner(row) is not None or any(field in row for field in fields)


def traversal_facts(row):
    """Recover the bounded implementations from the compiler recipes behind a cold archive."""
    owned = {BOUNDED_CMSG, E2FS_ACL, E2FS_DIRENT_TAIL, E2FS_OS_NAMES, E2FS_XATTR_ENTRIES,
             EXCLUSIVE_OPTIONS, HELP_NODES, INETUTILS_USAGE, OPTION_BOUNDS, "e2fs-dx-countlimit", "util-linux-ascii-case",
             "gnulib-getopt-exchange", "inetutils-help-columns", "inetutils-argp-input", "gnulib-basename", "gnulib-argp-short", "glibc-ctype-values", "gnulib-version-authors", "util-linux-bounded-longopt"}
    facts = {}
    for row in compiler_layers(row):
        for name, record in row.get("ffi_passes", {}).items():
            if name in owned and record["before"] != record["after"]:
                facts.setdefault(name, record["facts"])
        for field in ("bounded_parser", "bounded_cmp", "group_helper_sha256", "protodown_helper_sha256",
                      "route_cmsg", "route_attr_readers", "route_prefix_match"):
            if field in row:
                facts.setdefault(field, row[field])
        if "group_helper_sha256" in row and "helper_sha256" in row:
            facts.setdefault("route_table_helper", row["helper_sha256"])
    return facts


def preserves_traversals(parent, candidate):
    prior = traversal_facts(parent)
    if not prior:
        return True
    current = traversal_facts(candidate)
    return all(name in current and current[name] == facts for name, facts in prior.items())


def retained_folders(control, previous, paths, compiler_sources):
    """Filter by the selected compiler and archive bytes before ranking reductions."""
    release, base = read(control), read(previous)
    if not digest(control) == base["parent_link_sha256"] == compiler_sources["control_sha256"]:
        raise ValueError("retained receipts and compiler source inventory require the selected control")
    selected = {}
    for path in sorted(set(paths)):
        if path.name != "pilot.json" or not path.resolve().is_relative_to(ROOT / "work/analysis"):
            raise ValueError(f"expected a local cold-build receipt: {path}")
        # Cold builds publish their completed directory by renaming it out of a
        # TemporaryDirectory. Its intermediate pilot can already contain valid hashes.
        relative = path.resolve().relative_to(ROOT / "work/analysis")
        if any(re.fullmatch(r"tmp[a-z0-9_]{8}", part) for part in relative.parts[:-1]):
            continue
        try:
            row = read(path)
        except FileNotFoundError:
            continue
        key = row.get("archive")
        original = release["source_library_sha256"].get(key)
        if not original or row.get("control_sha256") != original:
            continue
        parent = base["archives"].get(key, {}).get("pilot", {})
        if (row.get("candidate_sha256") != parent.get("candidate_sha256", original)
                or row.get("parent_sources_sha256") != parent.get("parent_sources_sha256", compiler_sources["archives"].get(key))
                or not row.get("parent_sources_sha256") or not supports_replay(row)):
            continue
        total = row["raw_pointer_types_removed"]
        if total <= parent.get("raw_pointer_types_removed", 0) or total <= selected.get(key, (0,))[0]:
            continue
        if (path.parent / Path(key).name).is_file() and preserves_traversals(parent, row):
            selected[key] = total, path.parent
    return [selected[key][1] for key in sorted(selected)]


def archive_candidates(control, roots, alternatives):
    for root in roots:
        if not root.is_dir():
            raise ValueError(f"missing cold-build directory {root}")
        receipt = root / "pilot.json"
        paths = [receipt] if receipt.is_file() else []
        paths.extend(sorted(root.glob("*/pilot.json")))
        for path in paths:
            row = read(path)
            if supports_replay(row):
                yield path, row
    for manifest in alternatives:
        other = read(manifest)
        if other["parent_link_sha256"] != digest(control):
            raise ValueError("compatible archive selection uses a different compiler control")
        for key, item in other["archives"].items():
            path = (ROOT / item["directory"] / "pilot.json").resolve()
            if (not path.is_relative_to(ROOT / "work/analysis") or item["pilot"]["archive"] != key
                    or item["pilot"] != read(path)):
                raise ValueError(f"compatible selection differs from its cold receipt for {key}")
            yield path, item["pilot"]


def compiler_parents(release, keys):
    files = {key: {} for key in keys}
    if files:
        def observe(archive, module, checksum, data):
            selected = files.get(str(archive))
            if selected is not None:
                if str(module) in selected:
                    raise ValueError(f"duplicate compiler source {archive}/{module}")
                selected[str(module)] = checksum.hex()
        if len(files) == 1:
            # Use the same compiler-origin projection as a single cold rebuild.
            from cargo_source_parent import cargo_origin
            key, = files
            measure(release, inspect_module=observe, archive_pair=(cargo_origin(release, key), Path(key)))
        else:
            measure(release, inspect_module=observe)
    return {key: source_list_digest(modules) for key, modules in files.items() if modules}


def recount(control, previous, roots, output, tested=None, elf=None, *, projection=None, tested_control=None, tested_selection=None, alternatives=(), physical_selection=None):
    release, original = read(control), read(previous)
    if original["parent_link_sha256"] != digest(control) or original["parent_binary_sha256"] != release["binary"]["sha256"]:
        raise ValueError("selection belongs to a different compiler control")
    if (tested is None) != (elf is None):
        raise ValueError("supply both the canonical command report and the physical executable")
    proof = {"previous_selection_sha256": digest(previous), "compiler_control_sha256": digest(control)}
    if any((projection, tested_control, tested_selection)) and not all((projection, tested_control, tested_selection, tested)):
        raise ValueError("projected recount requires the original tested control, selection and canonical evidence")
    if physical_selection and (projection or not tested):
        raise ValueError("an alternate physical selection requires its canonical-tested executable on the same control")
    if alternatives:
        proof["compatible_selections_sha256"] = [digest(path) for path in alternatives]
    if tested:
        if projection:
            commands = projected_commands(control, previous, projection, tested_control, tested_selection, tested, elf)
            proof["projected_evidence_sha256"] = digest(projection)
        elif physical_selection:
            inputs, commands = checked_executable(control, physical_selection, tested, elf)
            matching_link_inputs(release, original["archives"], inputs)
            proof["physical_selection_sha256"] = digest(physical_selection)
        else:
            _, commands = checked_executable(control, previous, tested, elf)
        proof.update(tested_binary_sha256=commands["binary_sha256"], canonical_comparisons=commands["comparisons"],
                     tested_evidence_sha256=digest(tested))

    archives = {key: ROOT / item["directory"] for key, item in original["archives"].items()}
    selected = {}
    candidates = list(archive_candidates(control, roots, alternatives))
    # Older cold builds can have the same archive hash and different parent
    # source bytes. Check unselected archives before ranking those receipts.
    unselected = {row["archive"] for _, row in candidates if row["archive"] not in original["archives"]
                  and row["control_sha256"] == row["candidate_sha256"] == release["source_library_sha256"].get(row["archive"])}
    parents = compiler_parents(release, unselected)
    for path, row in candidates:
        key = row["archive"]
        parent = original["archives"].get(key, {}).get("pilot", {})
        expected = release["source_library_sha256"].get(key)
        if (expected != row["control_sha256"] or row["candidate_sha256"] != parent.get("candidate_sha256", expected)
                or row["parent_sources_sha256"] != parent.get("parent_sources_sha256", parents.get(key))):
            continue
        gain = row["raw_pointer_types_removed"] - parent.get("raw_pointer_types_removed", 0)
        if gain > selected.get(key, {}).get("gain", 0) and preserves_traversals(parent, row):
            archives[key] = path.parent
            selected[key] = dict(gain=gain, pilot_sha256=digest(path), archive_sha256=row["candidate_sha256"])
    if not selected:
        raise ValueError("no stronger FFI cleanups with the selected archive hashes")
    identical, changed = [], []
    for key, folder in archives.items():
        row = read(folder / "pilot.json")
        (identical if row["control_sha256"] == row["candidate_sha256"] else changed).append(folder)
    combined = plan(control, changed, extra_foreign=identical)
    for key, item in combined["archives"].items():
        parent = original["archives"].get(key)
        expected = parent["pilot"]["candidate_sha256"] if parent else release["source_library_sha256"][key]
        if item["pilot"]["candidate_sha256"] != expected or (key not in selected and item != parent):
            raise ValueError(f"replayed archive differs from the pinned selection for {key}")
    if combined["counts"]["all"]["after"] != original["counts"]["all"]["after"] - sum(v["gain"] for v in selected.values()):
        raise ValueError("full compiler census differs from the selected archive gains")
    if output.exists():
        raise FileExistsError(output)
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp) / "result"
        stage.mkdir()
        write_result(stage / "selection.json", combined)
        proof.update(identical_replacements=selected, counts=combined["counts"],
                     selection_sha256=digest(stage / "selection.json"))
        write_result(stage / "recount.json", proof)
        stage.rename(output)
    return proof


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for key in ("control", "previous", "output"):
        cli.add_argument(key, type=Path)
    cli.add_argument("roots", type=Path, nargs="*", help="cold archive directories or directories containing them")
    cli.add_argument("--compatible-selection", dest="alternatives", type=Path, action="append", default=[])
    cli.add_argument("--retained", type=Path, nargs=2, metavar=("RECEIPT_LIST", "COMPILER_SOURCES"),
                     help="screen retained pilot.json paths against a fingerprinted compiler-source inventory")
    cli.add_argument("--physical-selection", type=Path, help="exact selected archive manifest used in the physical link on this control")
    cli.add_argument("--tested", type=Path)
    cli.add_argument("--elf", type=Path)
    for field in ("projection", "tested-control", "tested-selection"):
        cli.add_argument("--" + field, type=Path)
    args = cli.parse_args()
    if args.retained:
        listing, inventory = args.retained
        args.roots.extend(retained_folders(args.control, args.previous, map(Path, listing.read_text().splitlines()), read(inventory)))
    report = recount(args.control, args.previous, args.roots, args.output, args.tested, args.elf,
                     projection=args.projection, tested_control=args.tested_control, tested_selection=args.tested_selection,
                     alternatives=args.alternatives, physical_selection=args.physical_selection)
    print(report["counts"]["all"]["after"])
