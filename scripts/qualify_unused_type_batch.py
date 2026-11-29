#!/usr/bin/env python3
"""Count unused C types on one compiler selection, then substitute the verified archives in one multicall link."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from collections import Counter
from functools import partial
import fcntl
from hashlib import sha256
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from audit_linked_pointers import measure
from build_scalar_alias_chains import receipt_scanner
from build_unused_c_types import replay_layer
from check_cargo_private_inlines import ROOT, digest
from link_rustbox_multicall import (E2FSPROGS_PROGRAMS, IPROUTE2_PROGRAMS, coalesce_identical_archive_members, namespace_acl_library, namespace_attr_library, namespace_bc_library, namespace_findutils_inputs, namespace_grep_library,
                                   namespace_kmod_library, namespace_ncurses_library, namespace_patch_library, namespace_sed_library, namespace_shadow_library,
                                   namespace_tar_inputs)
from preview_cargo_multicall import preview_link, qualified_inputs
from grouped_small_batches import batch_name, link_input as small_batch_input
from grouped_generator_inputs import m4_inputs, pkgconf_inputs, procps_inputs
from link_rustbox_multicall import namespace_flex_library, namespace_xz_library
from preview_bison_literal_lengths import namespace as bison_inputs
from preview_curl_month_array import namespace as curl_inputs
from preview_diffutils_help_catalogs import namespace as diffutils_inputs
from preview_file_compression_headers import namespace as file_inputs
from preview_less_message_catalog import namespaced as less_inputs
from preview_gawk_ctype import namespace as gawk_inputs
from preview_gnu_errno import namespace as gnu_inputs
from preview_checked_buffer import zstd_namespace
from preview_lz4_dictionary import namespace as lz4_inputs
from preview_e2p_error_names import engine_inputs as e2fs_inputs
from preview_routing_protocols import qualified_engines as routing_inputs
from prune_private_inlines import POINTER
from qualify_iproute2_combined_names import write_result
from verify_c_string_sources import census_scanners, syntax_tool


def simple_namespace(package, mapper):
    def namespace(path, residues, release, stage):
        archive, symbols = mapper(path, stage)
        if residues or symbols != release[package + "_namespaced_symbols"]:
            raise ValueError(f"{package} C linkage differs from the control")
        return archive, []
    return namespace


def inetutils_inputs(path, residues, release, stage):
    from link_rustbox_multicall import INETUTILS_PROGRAMS, namespace_inetutils_program

    programs = {f"lib{name}_audit.a": name for name in INETUTILS_PROGRAMS}
    if path.name not in programs or residues:
        raise ValueError(f"unexpected Inetutils link inputs for {path.name}: {residues}")
    engine = programs[path.name]
    boundary = None
    if engine == "telnet":
        boundary = Path("/rustbox-inetutils/normalized-clang/lib/libgnu_a-printf-args.o")
        if digest(boundary) != release["source_library_sha256"][str(boundary)]:
            raise ValueError("Inetutils telnet C boundary differs from the link control")
    _, archive, object_file, symbols = namespace_inetutils_program(engine, path, boundary, stage)
    if symbols != release["inetutils_namespaced_symbols"][engine]:
        raise ValueError(f"Inetutils {engine} C linkage differs from the control")
    return archive, [object_file] if object_file is not None else []


def findutils_inputs(path, residues, release, stage):
    archive, objects, symbols = namespace_findutils_inputs(path, residues, stage)
    if symbols != release["findutils_namespaced_symbols"]:
        raise ValueError("Findutils private linker symbols differ from the control")
    return archive, objects


def shadow_inputs(path, residues, release, stage):
    # The production link coalesces Shadow's shared runtime against the original
    # Procps staticlib before namespace isolation. Verify the same members here.
    inputs = release["source_library_sha256"]
    provider, = (name for name in inputs if Path(name).name == "libprocps_ng_4_0_7_normalized_audit.a")
    if residues or digest(ROOT / provider) != inputs[provider]:
        raise ValueError("Shadow runtime provider differs from the control")
    archive, members, _ = coalesce_identical_archive_members(ROOT / provider, path,
        stage / "src/.rustbox-shadow-runtime", "Shadow/Procps pinned Rust runtime")
    mapped, symbols = namespace_shadow_library(archive, stage)
    if members != release["shadow_coalesced_runtime_members"] or symbols != release["shadow_namespaced_symbols"]:
        raise ValueError("Shadow runtime or private symbols differ from the control")
    return mapped, []


def tar_inputs(path, residues, release, stage):
    archive, objects, symbols, imports = namespace_tar_inputs(path, residues, release["acl_namespaced_symbols"], stage)
    if symbols != release["tar_namespaced_symbols"] or imports != release["tar_acl_imports"]:
        raise ValueError("GNU tar private symbols or ACL imports differ from the control")
    return archive, objects


PACKAGES = {
    "attr-2.6.0": simple_namespace("attr", namespace_attr_library),
    "acl-2.4.0": simple_namespace("acl", namespace_acl_library),
    "bison-3.8.2": bison_inputs,
    "flex-2.6.4": simple_namespace("flex", namespace_flex_library),
    "m4-1.4.21": m4_inputs,
    "pkgconf-3.0.11": pkgconf_inputs,
    "procps-ng-4.0.7": procps_inputs,
    "xz-5.8.4": simple_namespace("xz", namespace_xz_library),
    "bc-1.08.2": simple_namespace("bc", namespace_bc_library),
    "curl-8.23.0": curl_inputs,
    "diffutils-3.12": diffutils_inputs,
    "file-5.48": file_inputs,
    "findutils-4.10.0": findutils_inputs,
    "gawk-5.4.0": gawk_inputs,
    "gzip-1.14": partial(gnu_inputs, "gzip"),
    "grep-3.12": simple_namespace("grep", namespace_grep_library),
    "inetutils-2.8": inetutils_inputs,
    "kmod-34.3": simple_namespace("kmod", namespace_kmod_library),
    "less-710": less_inputs,
    "lz4-1.11.1": lz4_inputs,
    "ncurses-6.6": simple_namespace("ncurses", namespace_ncurses_library),
    "patch-2.8": simple_namespace("patch", namespace_patch_library),
    "sed-4.10": simple_namespace("sed", namespace_sed_library),
    "shadow-4.20.4": shadow_inputs,
    "tar-1.35": tar_inputs,
    "zstd-1.5.7": zstd_namespace,
}


def e2fs_engine(key, row):
    if Path(key).parts[2] == "e2fsprogs-1.47.4" and ("private_engine_exports" in row or
            ("rustc_archive" in row and any(field in row for field in ("unused_after_foreign", "ffi_passes", "selected_closed_inlines", "selected_foreign_declarations")))):
        for engine in E2FSPROGS_PROGRAMS:
            if Path(key).name == f"lib{engine}_audit.a":
                return engine
    return None


def routing_engine(key, row):
    if Path(key).parts[2] == "iproute2-7.3.0" and any(
            field in row for field in ("unused_after_foreign", "ffi_passes", "group_helper_sha256", "selected_closed_inlines", "selected_foreign_declarations")):
        for engine in IPROUTE2_PROGRAMS:
            if Path(key).name == f"lib{engine}_audit.a":
                return engine
    return None


def replay_selected_modules(modules, read, row, scanner=None):
    """Reconstruct one pinned compiler selection and check its per-module receipts."""
    from build_current_foreign_declarations import replay_compiler_layer
    identical = row["candidate_sha256"] == row["control_sha256"]
    if "group_helper_sha256" in row and "helper_sha256" in row:
        from build_iproute2_group_route_tables import closed_sites_from, foreign_replay, substitute
        from build_scalar_ffi import replay_layer as replay_sources
        return replay_sources(modules, read, row, None, transform=lambda crate, sources, _: substitute(
            crate, sources, row.get("route_declaration_parent"), protodown="protodown_helper_sha256" in row,
            stdio="route_stdio" in row, cmsg="route_cmsg" in row, closed_sites=closed_sites_from(row),
            prefix_match="route_prefix_match" in row, attr_readers="route_attr_readers" in row, unused_layouts="route_unused_layouts" in row, socket_layouts="route_socket_layouts" in row,
            private_engine=row.get("route_private_exports",{}).get("engine"), foreign_diagnose=foreign_replay(row)))
    if "private_engine_exports" in row:
        from build_scalar_ffi import replay_layer as replay_sources
        from build_e2fsprogs_private_exports import transform
        return replay_sources(modules, read, row, None, transform=lambda crate,sources,_: transform(crate, sources, row["private_engine_exports"]))
    if "discarded_private_wrappers" in row:
        from build_scalar_ffi import replay_layer as replay_sources
        from qualify_less_unused_wrappers import transform
        return replay_sources(modules, read, row, None, transform=lambda crate,sources,_: transform(crate, sources, row["wrapper_parent"]))
    if "selected_foreign_declarations" in row:
        from build_selected_foreign_declarations import recorded
        from build_scalar_ffi import replay_layer as replay_sources
        return replay_sources(modules, read, row, None, transform=lambda c, s, _: recorded(row)(c, s))
    if "selected_closed_inlines" in row:
        from build_selected_closed_inlines import recorded
        from build_scalar_ffi import replay_layer as replay_sources
        return replay_sources(modules, read, row, None, transform=lambda c, s, _: recorded(row)(c, s))
    if "ffi_passes" in row:
        from build_ffi_cohort import transform
        from build_scalar_ffi import replay_layer as replay_sources
        def apply(crate, sources, tool):
            return transform(crate, sources, row.get("ffi_parent"), list(row["ffi_order"]))
        return replay_sources(modules, read, row, None, transform=apply)
    if receipt_scanner(row):
        from build_scalar_alias_chains import transform as share_aliases
        from build_scalar_ffi import replay_layer as replay_sources
        name = receipt_scanner(row)
        def aliases(crate, sources, scanner):
            return share_aliases(crate, sources, scanner, name=name)
        return replay_sources(modules, read, row, syntax_tool(name), transform=aliases)
    elif "variadic_scanner_sha256" in row:
        from build_variadic_ffi import replay_layer as replay_variadic
        return replay_variadic(modules, read, row, syntax_tool("variadic-ffi"))
    elif "private_c_helper_scanner_sha256" in row:
        from build_private_c_helpers import recorded
        from build_scalar_ffi import replay_layer as replay_sources
        def helpers(crate, sources, tool):
            return recorded(row)(crate, sources)
        return replay_sources(modules, read, row, None, transform=helpers)
    elif "bounded_parser" in row:
        from build_bounded_parser_layer import transform as bounded
        from build_scalar_ffi import replay_layer as replay_sources
        def on_declarations(crate, sources, tool):
            return bounded(crate, sources, row["declaration_parent"], tool, include_cmp="bounded_cmp" in row)
        return replay_sources(modules, read, row, scanner, transform=on_declarations)
    elif "unused_after_foreign" in row:
        from build_cascaded_declarations import transform as cascade
        from build_scalar_ffi import replay_layer as replay_sources
        def after_foreign(crate, sources, tool):
            return cascade(crate, sources, row["foreign_declarations"], tool)
        return replay_sources(modules, read, row, scanner or syntax_tool("unused-c-types"), transform=after_foreign)
    elif identical and "ranges" in row:
        return replay_compiler_layer(modules, read, row)
    elif "foreign_declarations" in row:
        from build_scalar_ffi import replay_layer as replay_sources
        from build_stacked_declarations import transform
        def stacked(crate, sources, tool):
            return transform(crate, sources, row.get("private_helpers") or row["unused_types"], row["foreign_declarations"], tool)
        return replay_sources(modules, read, row, scanner or syntax_tool("unused-c-types"), transform=stacked)
    else:
        return replay_layer(modules, read, row, scanner or syntax_tool("unused-c-types"))


@census_scanners()
def plan(link, pilots, *, identical_foreign=False, extra_foreign=(), inspect_candidate=None):
    from glibc_ctype_values import removes_table_reads
    raw = link.read_bytes()
    release = json.loads(raw)
    rows, sources = {}, {}
    foreign_keys = set()
    directories = [(d, identical_foreign) for d in pilots] + [(d, True) for d in extra_foreign]
    for directory, foreign in directories:
        row = json.loads((directory / "pilot.json").read_bytes())
        key = row["archive"]
        if (key in rows or (not foreign and Path(key).parts[2] not in PACKAGES and not e2fs_engine(key, row)
                                and not routing_engine(key, row) and not batch_name(key))
                or release["source_library_sha256"].get(key) != row["control_sha256"]
                or digest(directory / Path(key).name) != row["candidate_sha256"]
                or (row["candidate_sha256"] == row["control_sha256"]) != foreign
                or row["raw_pointer_types_removed"] < 0
                or (row["raw_pointer_types_removed"] == 0 and not removes_table_reads(row.get("ffi_passes", {})))):
            raise ValueError(f"unexpected cold archive for {key}")
        if foreign:
            foreign_keys.add(key)
        rows[key] = dict(directory=directory.resolve().relative_to(ROOT).as_posix(), pilot=row)
        sources[key] = {}

    if not rows:
        raise ValueError("no archives selected")
    frequency = Counter()
    pointers = {}
    with TemporaryDirectory() as tmp:
        store = Path(tmp)
        def observe(archive, module, checksum, data):
            key = str(archive)
            sha = checksum.hex()
            frequency[sha] += 1
            if sha not in pointers:
                pointers[sha] = len(POINTER.findall(data))
            if key in rows:
                if str(module) in sources[key]:
                    raise ValueError(f"duplicate compiler input in {key}")
                sources[key][str(module)] = sha
                blob = store / sha
                if not blob.exists():
                    blob.write_bytes(data)
            elif inspect_candidate is not None:
                inspect_candidate(archive, module, checksum, data)

        audit = measure(release, inspect_module=observe, include_standalone_modules=True)
        def totals():
            return dict(all=sum(n * pointers[k] for k, n in frequency.items()),
                        counting_identical_files_once=sum(pointers[k] for k, n in frequency.items() if n))
        before = totals()
        if any(before[k] != audit[k]["raw_pointer_type_tokens"] for k in before):
            raise ValueError("source enumeration differs from the control census")
        scanner = syntax_tool("unused-c-types") if set(rows) != foreign_keys else None
        for key, modules in sources.items():
            def read(module):
                return (store / modules[module]).read_bytes()
            row = rows[key]["pilot"]
            changes = replay_selected_modules(modules, read, row, scanner)
            removed = 0
            for module, data in changes.items():
                old, new = modules[module], sha256(data).hexdigest()
                pointers[new] = len(POINTER.findall(data))
                removed += pointers[old] - pointers[new]
                frequency[old] -= 1
                frequency[new] += 1
            if inspect_candidate is not None:
                for module, original_sha in modules.items():
                    if module in changes:
                        data = changes[module]
                        checksum = sha256(data).digest()
                    else:
                        data = read(module)
                        checksum = bytes.fromhex(original_sha)
                    inspect_candidate(Path(key), Path(module), checksum, data)
            if removed != row["raw_pointer_types_removed"]:
                raise ValueError(f"source recount differs from compiler receipt for {key}")
        after = totals()
    if link.read_bytes() != raw:
        raise ValueError("link changed during source replay")
    return dict(parent_link_sha256=sha256(raw).hexdigest(), parent_binary_sha256=audit["binary_sha256"],
                counts={k: dict(before=before[k], after=after[k]) for k in before}, archives=rows)


def inspect_selection(link, manifest, inspect_module):
    """Visit each selected compiler input, including standalone modules, after replaying the archive edits."""
    pinned = manifest.read_bytes()
    selected = json.loads(pinned)
    if selected["parent_link_sha256"] != digest(link):
        raise ValueError("selection belongs to another compiler control")
    changed, identical = [], []
    for item in selected["archives"].values():
        row = item["pilot"]
        slots = identical if row["candidate_sha256"] == row["control_sha256"] else changed
        slots.append(ROOT / item["directory"])
    replayed = plan(link, changed, extra_foreign=identical, inspect_candidate=inspect_module)
    if replayed != selected or manifest.read_bytes() != pinned:
        raise ValueError("replayed compiler sources differ from the selected census")
    return replayed, sha256(pinned).hexdigest()


def materialize(link, manifest):
    """Rebuild missing pinned archives in private staging and replay the full source census."""
    selection = json.loads(manifest.read_bytes())
    if digest(link) != selection["parent_link_sha256"]:
        raise ValueError("manifest belongs to a different compiler selection")
    changed, identical = [], []
    for key, item in selection["archives"].items():
        row = item["pilot"]
        relative = Path(item["directory"])
        if row["archive"] != key or relative.parts[:2] != ("work", "analysis") or ".." in relative.parts:
            raise ValueError("invalid archive or build directory in compiler selection")
        directory = (ROOT / relative).resolve()
        if not directory.is_relative_to(ROOT / "work/analysis"):
            raise ValueError("build directory must remain inside the local analysis tree")
        foreign = row["control_sha256"] == row["candidate_sha256"]
        (identical if foreign else changed).append(directory)
        directory.parent.mkdir(parents=True, exist_ok=True)
        with directory.with_name(directory.name + ".materialize.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            def verify(stage):
                if (json.loads((stage / "pilot.json").read_bytes()) != row
                        or digest(stage / Path(key).name) != row["candidate_sha256"]):
                    raise ValueError(f"rebuilt archive or compiler inputs differ for {key}")
            if directory.exists():
                verify(directory)
            else:
                with TemporaryDirectory(dir=directory.parent) as tmp:
                    stage = Path(tmp) / "archive"
                    if "private_engine_exports" in row:
                        from build_e2fsprogs_private_exports import build
                        build(link, key, row["private_engine_exports"], stage)
                    elif "discarded_private_wrappers" in row:
                        from qualify_less_unused_wrappers import build_parent
                        build_parent(link, key, row["wrapper_parent"], stage)
                    elif "selected_foreign_declarations" in row:
                        from build_selected_foreign_declarations import build
                        build(link, key, row["foreign_declaration_parent"], stage)
                    elif "selected_closed_inlines" in row:
                        from build_selected_closed_inlines import build
                        build(link, key, row["closed_inline_parent"], stage, probe_hidden="hidden_inline_diagnostics" in row)
                    elif "ffi_passes" in row:
                        from build_ffi_cohort import build
                        build(link, key, row.get("ffi_parent"), row["ffi_order"], stage)
                    elif receipt_scanner(row):
                        from build_scalar_alias_chains import trial
                        trial(link, key, stage, name=receipt_scanner(row))
                    elif "group_helper_sha256" in row and "helper_sha256" in row:
                        from build_iproute2_group_route_tables import build
                        build(link, key, stage, row.get("route_declaration_parent"), protodown="protodown_helper_sha256" in row,
                              stdio="route_stdio" in row, cmsg="route_cmsg" in row, closed="route_closed_inlines" in row,
                              prefix_match="route_prefix_match" in row, attr_readers="route_attr_readers" in row, unused_layouts="route_unused_layouts" in row, socket_layouts="route_socket_layouts" in row,
                              private_exports="route_private_exports" in row, foreign="route_foreign_declarations" in row)
                    elif "variadic_scanner_sha256" in row:
                        from build_variadic_ffi import build
                        build(link, key, stage)
                    elif "private_c_helper_scanner_sha256" in row:
                        from build_private_c_helpers import build
                        build(link, key, stage)
                    elif "bounded_parser" in row:
                        from build_bounded_parser_layer import build
                        build(link, row["declaration_parent"], stage, include_cmp="bounded_cmp" in row)
                    elif "unused_after_foreign" in row:
                        from build_cascaded_declarations import trial
                        foreign_manifest = Path(tmp) / "foreign.json"
                        write_result(foreign_manifest, {"archives": {key: {"pilot": row["foreign_declarations"]}}})
                        trial(link, foreign_manifest, key, stage)
                    elif "foreign_declarations" in row:
                        from build_stacked_declarations import build
                        build(link, row.get("private_helpers") or row["unused_types"], row["foreign_declarations"], key, stage)
                    else:
                        script = "build_current_foreign_declarations.py" if "ranges" in row else "build_unused_c_types.py"
                        subprocess.run([sys.executable, "-B", ROOT / "scripts" / script,
                                        "--link", link, "--archive", key, "--output", stage], check=True)
                    verify(stage)
                    stage.rename(directory)
    if plan(link, changed, extra_foreign=identical) != selection:
        raise ValueError("reconstructed selection differs from the committed census")
    print(f"Verified {len(changed) + len(identical)} archives and the complete compiler census", flush=True)


def prepare_selected_inputs(link, log, selection):
    raw = link.read_bytes()
    selected = selection.read_bytes()
    report = json.loads(selected)
    release = json.loads(raw)
    if report["parent_link_sha256"] != sha256(raw).hexdigest() or report["parent_binary_sha256"] != release["binary"]["sha256"]:
        raise ValueError("compiler selection belongs to a different control")
    stages, identical = {}, {}
    direct, directories, routing = {}, {}, {}
    batch_paths = {}
    repeated = {}
    argv = None
    for key, item in report["archives"].items():
        directory = ROOT / item["directory"]
        row = item["pilot"]
        if row["archive"] != key or row != json.loads((directory / "pilot.json").read_bytes()):
            raise ValueError(f"cold compiler receipt changed for {key}")
        if row["control_sha256"] == row["candidate_sha256"]:
            sha = row["control_sha256"]
            if (release["source_library_sha256"].get(key) != sha or digest(ROOT / key) != sha
                    or digest(directory / Path(key).name) != sha):
                raise ValueError(f"byte-identical archive changed for {key}")
            identical[key] = sha
            continue
        if batch_name(key):
            if argv is None:
                from preview_cargo_multicall import linker_arguments
                argv = linker_arguments(log)
            stages[key], direct_path = small_batch_input(key, row, directory, release, argv, control_hash=report["parent_link_sha256"])
            if direct_path is not None:
                batch_paths[direct_path] = argv.count(str(ROOT / direct_path))
            continue
        engine = e2fs_engine(key, row)
        if engine:
            if engine in direct:
                raise ValueError(f"multiple inputs for E2fsprogs {engine}")
            direct[engine], directories[engine] = row, directory
            continue
        engine = routing_engine(key, row)
        if engine:
            if engine in routing:
                raise ValueError(f"multiple inputs for IPRoute2 {engine}")
            routing[engine] = (key, row, directory / Path(key).name)
            continue
        if Path(key).parts[2] == "procps-ng-4.0.7":
            repeated[Path("src/.rustbox-procps") / Path(key).name] = 2
        if Path(key).parts[2] == "pkgconf-3.0.11":
            batch_paths[Path(key)] = 1
        package = Path(key).parts[2]
        namespace = PACKAGES[package]
        if package == "less-710":
            from qualify_less_unused_wrappers import qualified_namespace
            namespace = qualified_namespace(row)
        if package == "inetutils-2.8":
            from grouped_inetutils_control import adapter
            namespace = adapter(ROOT / key, release, report["parent_link_sha256"], namespace)
        from package_private_exports import qualified_namespace as package_namespace
        namespace = package_namespace(release, key, row, namespace)
        stages[key] = qualified_inputs(release, directory, row, namespace)

    engine_records = {}
    control_hash = report["parent_link_sha256"]
    e2fs = e2fs_inputs(release, direct, directories, control_hash=control_hash,
                       capture=engine_records.setdefault("e2fsprogs", {})) if direct else None

    def resolve_routing(engine, key, expected):
        selected, row, archive = routing[engine]
        if selected != key or row["control_sha256"] != expected or digest(archive) != row["candidate_sha256"]:
            raise ValueError(f"IPRoute2 archive differs from its compiler receipt for {engine}")
        return archive, row["candidate_sha256"]

    iproute = routing_inputs(release, {key for key, _, _ in routing.values()}, routing, resolve_routing,
                             control_hash=control_hash, capture=engine_records.setdefault("iproute2", {}),
                             private_stages={n:r["route_private_exports"] for n,(_,r,_) in routing.items() if "route_private_exports" in r}) if routing else None

    def prepare(name, stage):
        objects, changed, hashes = [], set(), dict(identical)
        metadata = {}
        if e2fs:
            objects, changed, meta = e2fs(name, stage)
            hashes.update({direct[engine]["archive"]: sha for engine, sha in meta["engine_sha256"].items()})
            if "debugfs_absent_private_trie_symbol" in meta:
                metadata["debugfs_absent_private_trie_symbol"] = meta["debugfs_absent_private_trie_symbol"]
        if iproute:
            files, replaced, meta = iproute(name, stage)
            objects.extend(files)
            changed.update(replaced)
            hashes.update({value[0]: meta["engine_archive_sha256"][engine] for engine, value in routing.items()})
        for key, build in stages.items():
            files, replaced, meta = build(name, stage)
            objects.extend(files)
            changed.update(replaced)
            hashes[key] = meta["archive_sha256"]
        metadata["archive_sha256"] = hashes
        if name == "candidate" and (routing or direct):
            from engine_namespace_cache import link_evidence
            metadata.update(link_evidence(stage, changed, routing, direct))
        if name == "parent" and engine_records:
            metadata["namespace_control"] = engine_records
        return objects, changed, metadata

    return raw, selected, prepare, batch_paths, repeated


def relink(link, log, selection, output):
    raw, selected, prepare, batch_paths, repeated = prepare_selected_inputs(link, log, selection)
    preview_link(link, raw, log, output, prepare, lambda elf, stage: dict(selection_sha256=sha256(selected).hexdigest()),
                 keep_candidate_map=True,
                 **({"direct_archives": batch_paths} if batch_paths else {}),
                 **({"repeated_build_inputs": repeated} if repeated else {}))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    operations = p.add_subparsers(dest="operation", required=True)
    for operation in ("plan", "identical-foreign"):
        scan = operations.add_parser(operation)
        scan.add_argument("link", type=Path)
        scan.add_argument("output", type=Path)
        scan.add_argument("pilots", type=Path, nargs="+")
    restore = operations.add_parser("materialize", help="restore pinned archives and verify their compiler inputs")
    restore.add_argument("link", type=Path)
    restore.add_argument("selection", type=Path)
    build = operations.add_parser("link")
    for name in ("link", "log", "selection", "output"):
        build.add_argument(name, type=Path)
    args = p.parse_args()
    if args.operation == "materialize":
        materialize(args.link, args.selection)
    elif args.operation != "link":
        write_result(args.output, plan(args.link, args.pilots, identical_foreign=args.operation == "identical-foreign"))
    else:
        relink(args.link, args.log, args.selection, args.output)
