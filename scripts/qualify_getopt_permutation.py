#!/usr/bin/env python3
"""Cold-build selected getopt replacements and compare their single multicall link against GNU."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import fcntl
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

from build_ffi_cohort import ARGP_COLUMNS, ARGP_INPUT, ARGP_SHORT, BASENAME, CTYPE_VALUES, GETOPT_EXCHANGE, VERSION_AUTHORS, build
from qualify_projected_archives import checked_executable
from recount_identical_ffi import preserves_traversals, traversal_facts
from test_getopt_permutation_commands import CASES
from test_gnulib_getopt_exchange import FIXTURE, PACKAGES, replacement, source_path
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import ROOT, digest, read, write_result

ORACLE = ROOT / "evidence/gnulib-getopt-exchange-oracles.json"
COMMANDS = ROOT / "evidence/gnulib-getopt-permutation-control.json"


def check_oracles():
    reports = read(ORACLE)
    if reports.keys() != PACKAGES.keys():
        raise ValueError("missing canonical GNU getopt oracle")
    profiles = {r + "/" + c for r in ("1.99.0", "nightly-2023-04-15") for c in ("gcc", "clang-18")}
    for package, oracle in reports.items():
        source = source_path(package)
        if (oracle["source_sha256"] != digest(source) or oracle["function_sha256"] != PACKAGES[package][2]
                or oracle["helper_sha256"] != sha256(replacement(package)).hexdigest()
                or oracle["header_sha256"] != digest(source.with_name("getopt_int.h"))
                or oracle["fixture_sha256"] != {n: digest(FIXTURE / n) for n in ("compare.c", "probe.rs")}
                or set(oracle["compilers"]) != profiles or any(v != dict(rotated=23936, idle=133280, memcheck=157216)
                                                              for v in oracle["compilers"].values())):
            raise ValueError(f"GNU getopt code or state coverage changed for {package}")
    return digest(ORACLE)


@lru_cache(maxsize=1)
def expected_stages():
    """Keep the reviewed per-function facts available across archive parents."""
    files = {GETOPT_EXCHANGE: "gnulib-getopt-exchange-source", ARGP_COLUMNS: "inetutils-help-columns-source",
             ARGP_INPUT: "inetutils-argp-input-source"}
    return {stage: {key: item["facts"] for key, item in read(ROOT / f"evidence/{name}.json")["archives"].items()}
            for stage, name in files.items()}


def verified_stages(row):
    known = expected_stages()
    key = row["archive"]
    if key not in known[GETOPT_EXCHANGE]:
        raise ValueError(f"unexpected archive for GNU getopt substitution: {key}")
    inherited = traversal_facts(row)
    present = []
    for stage, archives in known.items():
        if stage in inherited:
            if inherited[stage] != archives.get(key):
                raise ValueError(f"{key} differs from its reviewed {stage} source")
            present.append(stage)
    return present


@census_scanners()
def cold(control, parent_folder, store, *, permutation_only=False, include_paths=True, include_short=True, include_ctype=True,
         include_authors=True):
    check_oracles()
    parent = read(parent_folder / "pilot.json")
    key = parent["archive"]
    if (parent["control_sha256"] != read(control)["source_library_sha256"].get(key)
            or digest(parent_folder / Path(key).name) != parent["candidate_sha256"]):
        raise ValueError("invalid getopt compiler parent")
    package = Path(key).parts[2]
    order = [GETOPT_EXCHANGE]
    columns = package == "inetutils-2.8" and not permutation_only
    if columns:
        from test_inetutils_help_columns import checked_columns
        checked_columns()
        from test_inetutils_argp_input import checked_lookup
        checked_lookup()
        order.extend((ARGP_COLUMNS, ARGP_INPUT))
    inherited = verified_stages(parent)
    path_facts = None
    full_authors = include_authors and include_ctype and include_short and include_paths and not permutation_only
    if (columns and include_paths) or (full_authors and package == "tar-1.35"):
        from gnulib_basename import checked_oracle
        from qualify_gnulib_basename import ORACLE, RANK
        checked_oracle(ORACLE)
        path_facts = read(RANK)["archives"][key]["facts"]
        order.append(BASENAME)
        prior = traversal_facts(parent).get(BASENAME)
        if prior is not None:
            if prior != path_facts:
                raise ValueError("unrecognized GNU path traversal in compiler parent")
            inherited.append(BASENAME)
    short_facts = None
    ctype_facts = None
    author_facts = None
    if (include_short and include_paths and not permutation_only and package in ("inetutils-2.8", "tar-1.35")):
        from gnulib_argp_short import ranked_facts
        from test_gnulib_argp_short import checked
        checked(ROOT / "evidence/gnulib-argp-short-oracle.json")
        short_facts = ranked_facts(key)
        prior = traversal_facts(parent).get(ARGP_SHORT)
        if prior is not None:
            if prior != short_facts:
                raise ValueError("unrecognized short-option predicate in compiler parent")
            inherited.append(ARGP_SHORT)
        if include_ctype or short_facts["raw_pointer_types_removed"] or set(order) - set(inherited) or prior is not None:
            order.append(ARGP_SHORT)
        else:
            # This input has only live predicates. Bundle it with the next type reduction.
            short_facts = None
    if include_ctype and include_short and include_paths and not permutation_only:
        from qualify_glibc_ctype_values import reviewed
        from test_portable_ctype_values import checked as checked_ctype
        checked_ctype()
        ctype_facts = reviewed(key, control, gnu=package != "gawk-5.4.0")
        prior = traversal_facts(parent).get(CTYPE_VALUES)
        if prior is not None:
            if prior != ctype_facts:
                raise ValueError("unexpected glibc table substitution in compiler parent")
            inherited.append(CTYPE_VALUES)
        order.append(CTYPE_VALUES)
        if full_authors and package in ("tar-1.35", "inetutils-2.8"):
            from gnulib_version_authors import ranked_facts as author_source
            from test_gnulib_version_authors import checked as checked_authors
            checked_authors()
            author_facts = author_source(key)
            prior = traversal_facts(parent).get(VERSION_AUTHORS)
            if prior is not None:
                if prior != author_facts:
                    raise ValueError("GNU author formatting differs from the ranked compiler module")
                inherited.append(VERSION_AUTHORS)
            order.append(VERSION_AUTHORS)
    missing = [stage for stage in order if stage not in inherited]
    if not missing:
        return parent_folder
    expected = build(control, key, parent, missing)
    if path_facts is not None and traversal_facts(expected).get(BASENAME) != path_facts:
        raise ValueError("grouped GNU path replacement differs from independently ranked compiler source")
    if short_facts is not None and traversal_facts(expected).get(ARGP_SHORT) != short_facts:
        raise ValueError("combined GNU short-option substitutions differ from the reviewed compiler sources")
    if ctype_facts is not None and traversal_facts(expected).get(CTYPE_VALUES) != ctype_facts:
        raise ValueError("combined GNU character lookups differ from the measured source expressions")
    if author_facts is not None and traversal_facts(expected).get(VERSION_AUTHORS) != author_facts:
        raise ValueError("combined GNU author-table substitutions differ from the checked formatters")
    if not (set(order) - {BASENAME, ARGP_SHORT, CTYPE_VALUES, VERSION_AUTHORS}).issubset(verified_stages(expected)) or not preserves_traversals(parent, expected):
        raise ValueError("GNU traversal replacements or inherited implementations changed")
    store.mkdir(parents=True, exist_ok=True)
    folder = store / (Path(key).stem + "-" + expected["candidate_sources_sha256"][:16])
    with folder.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not folder.is_dir():
            build(control, key, parent, missing, folder)
        if read(folder / "pilot.json") != dict(expected, candidate_sha256=digest(folder / Path(key).name)):
            raise ValueError("cold getopt archive differs from pinned source replay")
    return folder


def group(control, empty, link_log, folders, output):
    oracle_sha = check_oracles()
    records = {}
    flags = []
    with_columns, with_lookup = set(), set()
    lookup_paths = {}
    basename_archives = {}
    short_archives = {}
    ctype_archives = {}
    author_archives = {}
    for folder in folders:
        row = read(folder / "pilot.json")
        key = row["archive"]
        order = verified_stages(row)
        if Path(key).parts[2] == "inetutils-2.8" and order in ([GETOPT_EXCHANGE, ARGP_COLUMNS], [GETOPT_EXCHANGE, ARGP_COLUMNS, ARGP_INPUT]):
            with_columns.add(key)
            if ARGP_INPUT in order:
                with_lookup.add(key)
                lookup_paths[key] = (folder / Path(key).name).resolve()
        elif order != [GETOPT_EXCHANGE]:
            raise ValueError("unexpected getopt group recipe")
        if key in records or digest(folder / Path(key).name) != row["candidate_sha256"]:
            raise ValueError("unexpected or repeated getopt archive")
        if BASENAME in traversal_facts(row):
            from qualify_gnulib_basename import RANK
            if traversal_facts(row)[BASENAME] != read(RANK)["archives"][key]["facts"]:
                raise ValueError("linked input differs from its bounded GNU path source")
            basename_archives[key] = row["candidate_sha256"]
        if ARGP_SHORT in traversal_facts(row):
            from gnulib_argp_short import ranked_facts
            if traversal_facts(row)[ARGP_SHORT] != ranked_facts(key):
                raise ValueError("linked archive differs from its reviewed short-option substitution")
            short_archives[key] = row["candidate_sha256"]
        if CTYPE_VALUES in traversal_facts(row):
            from qualify_glibc_ctype_values import reviewed
            if traversal_facts(row)[CTYPE_VALUES] != reviewed(key, control, gnu=Path(key).parts[2] != "gawk-5.4.0"):
                raise ValueError("linked archive differs from its checked glibc table replacements")
            ctype_archives[key] = row["candidate_sha256"]
        if VERSION_AUTHORS in traversal_facts(row):
            from gnulib_version_authors import ranked_facts as author_source
            if traversal_facts(row)[VERSION_AUTHORS] != author_source(key):
                raise ValueError("linked GNU formatter differs from its checked source")
            author_archives[key] = row["candidate_sha256"]
        records[key] = row["candidate_sha256"]
        flags.extend(["--identical" if row["control_sha256"] == row["candidate_sha256"] else "--replace", folder])
    if set(records) != set(expected_stages()[GETOPT_EXCHANGE]) or len(records) != 28 or read(empty)["archives"]:
        raise ValueError("getopt group requires all 28 cold archives and the original link")
    if with_lookup and with_lookup != with_columns:
        raise ValueError("incomplete set of Inetutils group lookup substitutions")
    if with_columns and len(with_columns) != 26:
        raise ValueError("incomplete set of Inetutils help-column substitutions")
    subprocess.run([sys.executable, "-B", ROOT / "scripts/qualify_package_rebuilds.py", control, empty, link_log,
                    output, "--linux-archive-cache", *flags], check=True)
    elf = output / "linked/rustbox"
    inputs, commands = checked_executable(control, output / "selection.json", output / "verified.json", elf)
    if {k: item["pilot"]["candidate_sha256"] for k, item in inputs.items()} != records:
        raise ValueError("getopt grouped link differs from its 28 cold objects")
    results = output / "permutation.json"
    if not results.exists():
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", "-v", f"{output.resolve()}:/results", "-w", "/work",
                        "-v", "rustbox-gawk-5.4.0:/rustbox-gawk:ro", "-v", "rustbox-inetutils-2.8:/rustbox-inetutils:ro",
                        "rustbox-e2fsprogs:2026-11-24", "python3", "-B", "scripts/test_getopt_permutation_commands.py",
                        "/results/linked/rustbox", commands["binary_sha256"], "/results/permutation.json"], check=True)
    result, baseline = read(results), read(COMMANDS)
    if (result != dict(baseline, binary_sha256=digest(elf)) or result["comparisons"] != 8 * sum(map(len, CASES.values()))
            or result["driver_sha256"] != digest(ROOT / "scripts/test_getopt_permutation_commands.py")):
        raise ValueError("public GNU permutation results differ from the command control")
    evidence = dict(binary_sha256=digest(elf), oracle_sha256=oracle_sha, archives=records, commands=commands,
                    permutation=result, linked_sha256=digest(output / "verified.json"))
    if author_archives:
        from test_gnulib_version_authors import checked as checked_authors
        evidence["version_authors_oracle_sha256"] = checked_authors()
        evidence["version_authors_archives"] = author_archives
    if ctype_archives:
        from test_portable_ctype_values import checked as checked_ctype
        evidence["ctype_oracles"] = checked_ctype()
        evidence["ctype_archives"] = ctype_archives
    if short_archives:
        from test_gnulib_argp_short import checked
        evidence["short_option_oracle_sha256"] = checked(ROOT / "evidence/gnulib-argp-short-oracle.json")
        evidence["short_option_archives"] = short_archives
    if basename_archives:
        from gnulib_basename import checked_oracle
        from qualify_gnulib_basename import ORACLE
        evidence["basename_oracle_sha256"] = checked_oracle(ORACLE)
        evidence["basename_archives"] = basename_archives
        from test_compiled_gnulib_basename import verify_group
        evidence["basename_compiled"] = verify_group(output, basename_archives)
    if with_columns:
        from test_inetutils_help_columns import checked_columns
        from test_inetutils_column_commands import PROFILES, TOOLS
        evidence["columns_oracle_sha256"] = checked_columns()
        path = output / "columns.json"
        if not path.is_file():
            subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                            "-v", f"{ROOT}:/work:ro", "-v", f"{output.resolve()}:/results", "-w", "/work",
                            "-v", "rustbox-inetutils-2.8:/rustbox-inetutils:ro", "rustbox-e2fsprogs:2026-11-24",
                            "python3", "-B", "scripts/test_inetutils_column_commands.py", "/results/linked/rustbox",
                            commands["binary_sha256"], "/results/columns.json"], check=True)
        columns = read(path)
        baseline = read(ROOT / "evidence/inetutils-help-column-command-control.json")
        if (columns != dict(baseline, binary_sha256=digest(elf))
                or columns["comparisons"] != len(PROFILES) * len(TOOLS) * 4
                or columns["driver_sha256"] != digest(ROOT / "scripts/test_inetutils_column_commands.py")):
            raise ValueError("GNU help column diagnostics differ from the canonical command control")
        evidence["columns"] = columns
    if with_lookup:
        from test_inetutils_argp_input import CASES as LOOKUP_CASES, checked_lookup
        oracle = checked_lookup()
        path = output / "group-input.json"
        if not path.is_file():
            cmd = ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--platform", "linux/amd64",
                   "-v", f"{ROOT}:/work:ro", "-v", f"{output.resolve()}:/results", "-w", "/work",
                   "-v", "rustbox-inetutils-2.8:/rustbox-inetutils:ro", "rustbox-e2fsprogs:2026-11-24",
                   "python3", "-B", "scripts/test_compiled_argp_input.py", "/results/group-input.json"]
            subprocess.run([*cmd, *(p.relative_to(ROOT) for _, p in sorted(lookup_paths.items()))], check=True)
        machine = read(path)
        expected = {Path(k).name: records[k] for k in with_lookup}
        if ({k: rec["archive_sha256"] for k, rec in machine["archives"].items()} != expected
                or machine["source_oracle_sha256"] != oracle
                or set(machine["code_profiles"]) != {rec["text_sha256"] for rec in machine["archives"].values()}
                or any(p["cases"] != LOOKUP_CASES or p["memcheck"] != LOOKUP_CASES for p in machine["code_profiles"].values())):
            raise ValueError("compiler archive lookup results differ from grouped link inputs")
        evidence["group_lookup_oracle_sha256"] = oracle
        evidence["group_lookup_archive_comparisons"] = machine
    return evidence


def rebase(control, selection, prior_group, store, empty, link_log, output):
    """Merge the complete GNU replacements onto one frozen compiler selection, retaining earlier builds."""
    from enroll_linked_ffi_passes import pass_gains
    previous, _ = checked_executable(control, prior_group / "selection.json", prior_group / "verified.json",
                                     prior_group / "linked/rustbox")
    prior_proof = read(prior_group / "getopt.json")
    base = read(selection)
    required = expected_stages()
    if (set(previous) != set(required[GETOPT_EXCHANGE]) or base["parent_link_sha256"] != digest(control)
            or prior_proof["binary_sha256"] != digest(prior_group / "linked/rustbox")
            or prior_proof["archives"] != {k: v["pilot"]["candidate_sha256"] for k, v in previous.items()}):
        raise ValueError("GNU group proof and compiler parents do not describe the same inputs")

    chosen, actions = {}, {}
    for key, old in sorted(previous.items()):
        current = base["archives"][key]
        wanted = {stage for stage, records in required.items() if key in records}
        if wanted != set(verified_stages(old["pilot"])):
            raise ValueError("previous GNU group is missing a reviewed replacement")
        if wanted == set(verified_stages(current["pilot"])):
            action, item = "already-selected", current
        elif pass_gains(old["pilot"], current["pilot"]) is not None:
            action, item = "reuse-qualified", old
        else:
            action, item = "rebase", current
        folder = ROOT / item["directory"]
        if read(folder / "pilot.json") != item["pilot"] or digest(folder / Path(key).name) != item["pilot"]["candidate_sha256"]:
            raise ValueError(f"retained archive changed for {key}")
        stronger = cold(control, folder, store)
        if stronger.resolve() != folder.resolve():
            action = "rebase"
            folder = stronger
        chosen[key] = folder
        actions[key] = action
    if all(v == "already-selected" for v in actions.values()):
        return dict(selection_sha256=digest(selection), actions=actions, group=None)

    if all(read(path / "pilot.json") == previous[key]["pilot"] for key, path in chosen.items()):
        target = prior_group
    else:
        target = output / "physical"
        if not (target / "getopt.json").exists():
            result = group(control, empty, link_log, chosen.values(), target)
            write_result(target / "getopt.json", result)
        records, _ = checked_executable(control, target / "selection.json", target / "verified.json", target / "linked/rustbox")
        if (set(records) != set(chosen) or any(rec["pilot"] != read(chosen[k] / "pilot.json") for k, rec in records.items())
                or read(target / "getopt.json")["binary_sha256"] != digest(target / "linked/rustbox")):
            raise ValueError("regrouped compiler inputs differ from the rebased archive plan")
    return dict(selection_sha256=digest(selection), actions=actions, group=str(target.relative_to(ROOT)),
                group_proof_sha256=digest(target / "getopt.json"))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    one = modes.add_parser("cold")
    one.add_argument("--permutation-only", action="store_true")
    one.add_argument("--without-version-authors", action="store_true", help="reproduce the preceding character-table profile")
    one.add_argument("--without-ctype-values", action="store_true", help="reproduce the parser and short-option profile")
    one.add_argument("--without-short-options", action="store_true", help="reproduce the earlier parser and basename profile")
    one.add_argument("--parser-only", action="store_true", help="reproduce the preceding Inetutils parser-only profile")
    for name in ("control", "parent_folder", "store"):
        one.add_argument(name, type=Path)
    all_tools = modes.add_parser("group")
    for name in ("control", "empty", "link_log", "output"):
        all_tools.add_argument(name, type=Path)
    all_tools.add_argument("folders", nargs="+", type=Path)
    resume = modes.add_parser("rebase", help="retain qualified archives and apply missing replacements on advanced parents")
    for name in ("control", "selection", "prior_group", "store", "empty", "link_log", "output"):
        resume.add_argument(name, type=Path)
    args = cli.parse_args()
    if args.mode == "cold":
        print(cold(args.control, args.parent_folder, args.store, permutation_only=args.permutation_only, include_paths=not args.parser_only,
                   include_short=not args.without_short_options, include_ctype=not args.without_ctype_values,
                   include_authors=not args.without_version_authors))
    elif args.mode == "rebase":
        args.output.mkdir(parents=True, exist_ok=True)
        with census_scanners():
            result = rebase(args.control, args.selection, args.prior_group.resolve(), args.store, args.empty,
                            args.link_log, args.output.resolve())
        write_result(args.output / "rebase.json", result)
    else:
        write_result(args.output / "getopt.json", group(args.control, args.empty, args.link_log, args.folders, args.output))
