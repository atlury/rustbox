#!/usr/bin/env python3
"""Prune matched, discarded private Rust C exports within one E2fsprogs multicall engine."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from build_checked_errno import replay
from cargo_archive_pilot import compile_mounted_sources, stage_selected_archive
from cargo_source_parent import cargo_origin, direct_crate
from check_e2fsprogs_dirhash_arrays import source_list_digest
from direct_source_pair import build_pair, direct_receipt, mounted_pair
from prune_private_inlines import POINTER
from qualify_unused_type_batch import replay_selected_modules
from verify_c_string_sources import syntax_tool
from verify_unused_type_rebase import ROOT, digest, read, write_result

INVENTORY = ROOT / "evidence/private-engine-export-candidates-600252.json"
GROUP_INVENTORY = ROOT / "evidence/private-engine-export-groups-600252.json"
RECIPE = ".rustbox-private-e2fs-exports.json"
MARKER = ".rustbox-discarded-e2fs-exports"
IDENT = re.compile(rb"[A-Za-z_][A-Za-z0-9_]*")
# A nested exported item, attribute or macro can change the link independently
# of the enclosing function. Leave such bodies to a more specific pass.
SPECIAL = re.compile(rb"#\s*\[|[A-Za-z_][A-Za-z0-9_]*\s*!\s*[({\[]")
HEADER = re.compile(rb'(?:#\[(?:no_mangle|unsafe\(no_mangle\)|inline(?:\(never\))?)\]\s*)+pub unsafe extern "C" fn\s+')


def source_edits(crate, sources, parent, sites, *, exact):
    changes = replay_selected_modules(sources, lambda m:(crate/m).read_bytes(), parent) if parent else {}
    targets = defaultdict(set)
    uses = Counter()
    for name, site in sites.items():
        if not IDENT.fullmatch(name.encode()):
            raise ValueError("invalid private C identifier")
        targets[site["module"]].add(name)
    names = {n.encode() for n in sites}
    hashes, data_by_hash = {}, {}
    for module, checksum in sources.items():
        source = (crate/module).read_bytes()
        if sha256(source).hexdigest() != checksum:
            raise ValueError("unexpected E2fsprogs source bytes")
        data = changes.get(module, source)
        key = sha256(data).hexdigest()
        hashes[module] = key
        uses.update(n for n in IDENT.findall(data) if n in names)
        if module in targets:
            data_by_hash[key] = data
    if parent and source_list_digest(hashes) != parent["candidate_sources_sha256"]:
        raise ValueError("E2fsprogs compiler parent differs")
    grouped = any("group_references" in site for site in sites.values())
    if grouped and any("group_references" not in site for site in sites.values()):
        raise ValueError("mixed private group and single-use recipes")
    spans, body_counts = {}, {}
    with TemporaryDirectory() as tmp:
        store = Path(tmp)
        for key, data in data_by_hash.items():
            (store/key).write_bytes(data)
        syntax = syntax_tool("pointer-functions")
        if data_by_hash:
            rows = json.loads(subprocess.check_output([syntax,store],input=json.dumps(sorted(data_by_hash)).encode()))
            if set(rows) != set(data_by_hash):
                raise ValueError("incomplete private function inventory")
        for module in sorted(targets.keys() & hashes.keys()):
            key = hashes[module]
            data = data_by_hash[key]
            for name, start, end, count, _, _ in sorted(rows[key], key=lambda row:-row[1]):
                if name not in targets[module] or (not grouped and uses[name.encode()] != 1):
                    continue
                body = data[start:end]
                header = HEADER.match(body)
                site = sites[name]
                if (not header or b"no_mangle" not in header[0] or SPECIAL.search(body, header.end())
                        or sha256(body).hexdigest() != site["function_sha256"] or count != site["pointer_types"]
                        or count <= 0 or len(POINTER.findall(body)) != count or not body.isascii()):
                    continue
                if name in spans:
                    raise ValueError("ambiguous E2fsprogs function")
                if grouped:
                    counts = Counter(t for t in IDENT.findall(body) if t in names)
                    expected = {n.encode():v for n,v in site["group_references"].items() if n.encode() in names}
                    if counts != expected or uses[name.encode()] != site["identifier_uses"]:
                        continue
                    body_counts[name.encode()] = counts
                spans[name] = (module, start, end)
    if grouped:
        from private_export_groups import closed_names
        allowed = {n.decode() for n in closed_names(uses, body_counts)}
    else:
        allowed = spans.keys()
    removed = {name:sites[name] for name in allowed}
    by_module = defaultdict(list)
    for name in removed:
        module, start, end = spans[name]
        by_module[module].append((start, end))
    for module, intervals in by_module.items():
        data = bytearray(data_by_hash[hashes[module]])
        for start, end in intervals:
            # Preserve source coordinates for every surviving item.
            data[start:end] = bytes(b if b in (10,13) else 32 for b in data[start:end])
        changes[module] = bytes(data)
    if exact and removed != sites:
        raise ValueError("reviewed private functions no longer match the compiled engine")
    return changes, removed


def transform(crate, sources, recipe):
    parent = recipe["compiler_parent"]
    edits, removed = source_edits(crate,sources,parent,recipe["functions"],exact=True)
    gain = sum(row["pointer_types"] for row in removed.values())
    total = sum(len(POINTER.findall((crate/m).read_bytes()))-len(POINTER.findall(data)) for m,data in edits.items())
    if gain <= 0 or total != (parent or {}).get("raw_pointer_types_removed",0) + gain:
        raise ValueError("private export count differs from the compiler inputs")
    result = dict(private_engine_exports=recipe, raw_pointer_types_removed=total)
    literal = recipe.get("post_literal")
    if literal:
        from build_ffi_cohort import run_pass, NATIVE_LITERALS, LEGACY_LITERALS
        if literal not in (NATIVE_LITERALS, LEGACY_LITERALS):
            raise ValueError("unrecognized E2fsprogs C-string compiler pass")
        with TemporaryDirectory() as tmp:
            view = Path(tmp)
            hashes = {}
            for module in sources:
                data = edits[module] if module in edits else (crate/module).read_bytes()
                path = view/module
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_bytes(data)
                hashes[module] = sha256(data).hexdigest()
            before = source_list_digest(hashes)
            updated, facts = run_pass(view, hashes, literal)
            delta = 0
            for module, data in updated.items():
                delta += len(POINTER.findall((view/module).read_bytes())) - len(POINTER.findall(data))
                hashes[module] = sha256(data).hexdigest()
            if delta != facts["raw_pointer_types_removed"]:
                raise ValueError("post-removal C-string compiler count differs")
            edits.update(updated)
            result["private_engine_passes"] = {literal:dict(before=before,after=source_list_digest(hashes),facts=facts)}
            result["raw_pointer_types_removed"] += delta
    return edits, result


def verify_origin(release, key, recipe):
    engine = recipe["engine"]
    parent = recipe["compiler_parent"]
    if recipe.get("post_literal"):
        from build_ffi_cohort import literal_pass
        if recipe["post_literal"] != literal_pass(release,key):
            raise ValueError("E2fsprogs C-string recipe differs from the actual toolchain")
    proof = read(GROUP_INVENTORY if recipe.get("closed_group") else INVENTORY)
    approved = proof["archives"].get(key, {})
    if (recipe["ranking_sha256"] != proof["private_inventory_sha256"] or recipe["control_map_sha256"] != proof["map_sha256"]
            or recipe["control_elf_sha256"] != proof["elf_sha256"] or approved.get("archive_sha256") != recipe["archive_sha256"]
            or not recipe["functions"] or any(approved.get("approved_sites", {}).get(name) != row for name,row in recipe["functions"].items())):
        raise ValueError("private function did not qualify against the checked GNU linker map")
    if (Path(key).parts[2] != "e2fsprogs-1.47.4" or Path(key).name != "lib"+engine+"_audit.a"
            or recipe["archive_sha256"] != release["source_library_sha256"][key]
            or recipe["control_elf_sha256"] != release["binary"]["sha256"]
            or not set(recipe["functions"]) <= set(release["e2fsprogs_namespaced_symbols"][engine])
            or (parent and (parent["archive"] != key or parent["candidate_sha256"] != recipe["archive_sha256"]))):
        raise ValueError("private E2fsprogs removal requires matching control archive and private linker namespace")


def candidate_symbols(release, selected):
    expected = release["e2fsprogs_namespaced_symbols"].copy()
    for engine, input_row in selected.items():
        row = input_row
        while row and "private_engine_exports" not in row:
            row = row.get("ffi_parent") or row.get("closed_inline_parent") or row.get("foreign_declaration_parent")
        if row is None:
            continue
        recipe = row["private_engine_exports"]
        if engine != recipe["engine"] or input_row["archive"] != row["archive"]:
            raise ValueError("E2fsprogs private ABI receipt belongs to another engine")
        verify_origin(release, row["archive"], recipe)
        expected[engine] = sorted(set(expected[engine]) - recipe["functions"].keys())
    return expected


def build(control, key, recipe, output):
    release = read(control)
    verify_origin(release,key,recipe)
    use_direct = direct_crate(cargo_origin(release,key)) is not None
    def apply(crate, sources):
        return transform(crate,sources,recipe)
    expected = direct_receipt(control,key,apply) if use_direct else replay(control,key,transform=apply)
    def prepare(stage):
        write_result(stage/RECIPE,recipe)
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp)/"archive"
        if use_direct:
            build_pair(control,stage,key,Path(__file__).name,["--direct",key],apply,prepare_stage=prepare,host_receipt=expected)
        else:
            stage_selected_archive(control,stage,key,MARKER,Path(__file__).name,prepare_crate=prepare,linux_scratch=True)
        if read(stage/"pilot.json") != dict(expected,candidate_sha256=digest(stage/Path(key).name)):
            raise ValueError("private export cold build differs from independent source replay")
        if output.exists():
            raise FileExistsError(output)
        stage.rename(output)


def select_recipe(control, selection, ranking, key, stronger=None, *, post_literal=False, closed_group=False):
    rank, selected, release = read(ranking), read(selection), read(control)
    choice = rank["archives"][key]
    if (rank["selection_sha256"] != digest(selection) or rank["control_sha256"] != digest(control)
            or rank["elf_sha256"] != release["binary"]["sha256"] or rank["confirmed_symbol_addresses"] <= 0
            or choice["family"] != "e2fsprogs"
            or (not closed_group and choice["namespace_prefix"] != "rustbox_e2fsprogs_"+choice["engine"]+"_private_")):
        raise ValueError("private linker inventory does not identify this compiler selection")
    parent = selected["archives"].get(key,{}).get("pilot")
    if stronger:
        later = read(stronger/"pilot.json")
        if (later.get("ffi_parent") != parent or later["archive"] != key
                or not later["candidate_sha256"] == choice["archive_sha256"] == digest(stronger/Path(key).name)):
            raise ValueError("additional source pass must reproduce the exact ranked archive")
        parent = later
    if closed_group:
        sites = choice["functions"]
    else:
        sites = {name:{k:row[k] for k in ("module","function_sha256","pointer_types")} for name,row in choice["functions"].items()
                 if row["archive_identifier_uses"]==1 and not row["unqualified_symbol_in_elf"]}
    if set(sites) != set(choice["functions"]):
        raise ValueError("unreviewed source references in map inventory")
    recipe = dict(engine=choice["engine"], compiler_parent=parent, functions=sites,
                  archive_sha256=choice["archive_sha256"], control_elf_sha256=rank["elf_sha256"],
                  control_map_sha256=rank["map_sha256"], ranking_sha256=digest(ranking))
    if closed_group:
        recipe["closed_group"] = True
    verify_origin(release,key,recipe)
    def nominate(crate,sources):
        edits, found = source_edits(crate,sources,parent,sites,exact=False)
        return edits, dict(functions=found)
    measure = direct_receipt if direct_crate(cargo_origin(release,key)) is not None else None
    preview = measure(control,key,nominate) if measure else replay(control,key,transform=nominate)
    if not preview["functions"]:
        raise ValueError("no reviewed private functions survive on the compiler parent")
    if post_literal:
        from build_ffi_cohort import literal_pass
        recipe["post_literal"] = literal_pass(release,key)
    return dict(recipe,functions=preview["functions"])


def compatible_parent(parent, current, archive_hash):
    """Accept the selected compiler input or a byte-identical ancestor of that input."""
    while parent != current:
        if not parent or parent["candidate_sha256"] != archive_hash:
            return False
        if "ffi_parent" in parent:
            parent = parent["ffi_parent"]
        elif "closed_inline_parent" in parent:
            parent = parent["closed_inline_parent"]
        else:
            return False
    return current is None or current["candidate_sha256"] == archive_hash


def enroll(control, previous, group, output):
    from qualify_projected_archives import checked_executable
    from select_ffi_literal_batch import save_recount

    inputs, commands = checked_executable(control, group/"selection.json", group/"verified.json", group/"linked/rustbox")
    if not {"e2fsprogs-gcc", "e2fsprogs-clang"} <= commands["suites"].keys():
        raise ValueError("missing canonical E2fsprogs compiler suites")
    base = read(previous)
    if base["parent_link_sha256"] != digest(control):
        raise ValueError("current source selection uses another compiler control")
    selected = base["archives"].copy()
    replacements = {}
    release = read(control)
    for key, item in inputs.items():
        row = item["pilot"]
        if "private_engine_exports" not in row:
            continue
        recipe = row["private_engine_exports"]
        verify_origin(release, key, recipe)
        folder = ROOT / item["directory"]
        if read(folder/"pilot.json") != row or digest(folder/Path(key).name) != row["candidate_sha256"]:
            raise ValueError(f"private export compiler receipt changed for {key}")
        current = selected.get(key, {}).get("pilot")
        parent = recipe["compiler_parent"]
        if not compatible_parent(parent, current, recipe["archive_sha256"]):
            continue
        private_gain = sum(f["pointer_types"] for f in recipe["functions"].values())
        other_gains = {name:stage["facts"]["raw_pointer_types_removed"] for name,stage in row.get("private_engine_passes", {}).items()}
        inherited_gain = (parent or {}).get("raw_pointer_types_removed", 0) - (current or {}).get("raw_pointer_types_removed", 0)
        gain = row["raw_pointer_types_removed"] - (current or {}).get("raw_pointer_types_removed", 0)
        if inherited_gain < 0 or gain != private_gain + sum(other_gains.values()) + inherited_gain:
            raise ValueError(f"independent private export counts disagree for {key}")
        selected[key] = item
        replacements[key] = dict(gain=gain, private_pointer_types=private_gain, private_functions=len(recipe["functions"]),
                                 inherited_pointer_types=inherited_gain, additional_passes=other_gains,
                                 pilot_sha256=digest(folder/"pilot.json"), candidate_sha256=row["candidate_sha256"])
    proof = dict(private_export_inventories={str(p.relative_to(ROOT)):digest(p) for p in
                 {GROUP_INVENTORY if item["pilot"]["private_engine_exports"].get("closed_group") else INVENTORY
                  for k,item in inputs.items() if k in replacements}}, tested_selection_sha256=digest(group/"selection.json"),
                 tested_link_evidence_sha256=digest(group/"verified.json"), tested_binary_sha256=commands["binary_sha256"],
                 canonical_comparisons=commands["comparisons"])
    return save_recount(control, previous, output, base, selected, replacements, proof)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--mounted", type=Path)
    cli.add_argument("--direct")
    sub = cli.add_subparsers(dest="mode")
    init = sub.add_parser("prepare")
    for arg in ("control","selection","ranking","output"):
        init.add_argument(arg,type=Path)
    init.add_argument("archive")
    init.add_argument("--stronger",type=Path)
    init.add_argument("--post-literals", action="store_true", help="convert compatible C strings in the same cold build")
    cold = sub.add_parser("build")
    for arg in ("control","recipe","output"):
        cold.add_argument(arg,type=Path)
    cold.add_argument("archive")
    init.add_argument("--closed-group", action="store_true", help="include verified internally referenced groups")
    selected = sub.add_parser("enroll")
    for arg in ("control", "previous", "group", "output"):
        selected.add_argument(arg,type=Path)
    a = cli.parse_args()
    if a.mounted:
        compile_mounted_sources(a.mounted,lambda c,s: transform(c,s,read(c/RECIPE)),MARKER,allow_identical=True)
    elif a.direct:
        work = Path("/trial")
        recipe = read(work/RECIPE)
        mounted_pair(work/"release.json",work/"result",a.direct,lambda c,s:transform(c,s,recipe),allow_identical=True)
    elif a.mode == "prepare":
        write_result(a.output,select_recipe(a.control,a.selection,a.ranking,a.archive,a.stronger,post_literal=a.post_literals,closed_group=a.closed_group))
    elif a.mode == "build":
        build(a.control,a.archive,read(a.recipe),a.output)
    elif a.mode == "enroll":
        result = enroll(a.control, a.previous, a.group, a.output)
        print(result["counts"]["all"]["after"] if result else "no compatible private exports")
    else:
        cli.error("supply prepare, build or enroll")
