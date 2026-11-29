#!/usr/bin/env python3
"""Exercise the canonical command suites for the archives selected in a grouped unused-type link."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from qualify_iproute2_combined_names import write_result
import unused_type_package_oracles as installed
import grouped_package_commands
from grouped_small_batches import PACKAGES as SMALL_PACKAGES, batch_name, run_batches


def prepare_programs(name, cc, elf, stage, baseline, directory):
    if name == "curl":
        reference = baseline["tests"]["differential"]
    elif name == "gawk":
        reference = baseline["differential"]
    else:
        reference = baseline["cross_compiler_differential"]
    expected = reference.get("comparisons", reference.get("cases"))
    pins = {}
    oracle = stage / "canonical"
    oracle.mkdir()

    def canonical(tool):
        key = baseline.get("binaries", {})
        if name in ("acl", "attr"):
            pin = key[tool][cc]["sha256"]
        elif name in ("bc", "diffutils"):
            pin = key[cc][tool]["sha256"]
        else:
            pin = key[cc]["sha256"]
        path = directory / f"{tool}-{cc}"
        local = oracle / path.name
        shutil.copy2(path, local)
        if digest(local) != pin:
            raise ValueError(f"{tool} {cc} oracle differs from the pinned binary")
        pins[tool] = pin
        return local

    if name == "gawk":
        source = Path("/rustbox-gawk") / ("oracle-" + cc)
        proof = json.loads((ROOT / "evidence/gawk-errno-archive.json").read_bytes())
        if digest(source / "gawk") != proof["public"]["canonical"][cc]:
            raise ValueError("GNU awk oracle differs")
        pins["gawk"] = proof["public"]["canonical"][cc]
        dispatch = stage / ("gawk-" + cc)
        dispatch.mkdir()
        (dispatch / "gawk").symlink_to(elf)
        (dispatch / "extension").symlink_to(ROOT / "build/gawk-5.4.0-hybrid/extension")
        args = ["--gcc-build", source, "--clang-build", dispatch]
    elif name in ("acl", "attr"):
        tools = ("attr", "getfattr", "setfattr") if name == "attr" else ("chacl", "getfacl", "setfacl")
        for tool in tools:
            canonical(tool)
            (stage / (tool + "-" + cc)).symlink_to(elf)
        args = ["--gcc-directory", oracle, "--gcc-suffix", cc, "--clang-directory", stage, "--clang-suffix", cc]
    elif name in ("bc", "diffutils"):
        args = []
        tools = ("bc", "dc") if name == "bc" else ("cmp", "diff", "diff3", "sdiff")
        for tool in tools:
            args.extend(["--gcc-" + tool, canonical(tool), "--clang-" + tool, elf])
    elif name in ("grep", "curl", "sed", "patch"):
        candidate = elf
        if name == "curl":
            candidate = stage / cc / "curl"
            candidate.parent.mkdir()
            candidate.symlink_to(elf)
        args = ["--gcc", canonical(name), "--clang", candidate]
    else:
        raise ValueError(f"missing canonical suite for {name}")
    return args, pins, expected


def e2fs_suite(cc, elf, stage, baseline, oracle):
    compiler = "clang-18" if cc == "clang" else cc
    metadata = oracle / (compiler + "-installed-metadata.json")
    if digest(metadata) != baseline["installed"][compiler]["metadata_sha256"]:
        raise ValueError("E2fsprogs installed binary inventory differs")
    root = Path("/rustbox-e2fsprogs") / ("stage-" + compiler)
    pins = {}
    for row in json.loads(metadata.read_bytes())["records"]:
        if row["kind"] == "elf":
            path = row["path"]
            if digest(root / path) != row["sha256"]:
                raise ValueError(f"unexpected canonical E2fsprogs executable {path}")
            pins[path] = row["sha256"]
    driver = ROOT / "tests/e2fsprogs-multicall-differential.py"
    out = stage / "commands.json"
    subprocess.run([sys.executable, "-B", driver, "--canonical-root", root, "--rustbox", elf, "--output", out], check=True)
    result = json.loads(out.read_bytes())
    expected = json.loads((ROOT / "evidence/e2fsprogs-1.47.4-multicall.json").read_bytes())["differential"]
    if (len(pins) != result["native_names"] or result["cases"] != result["passed"]
            or any(result[k] != expected[k] for k in ("native_names", "native_engines", "cases", "passed"))):
        raise ValueError("incomplete canonical E2fsprogs command suite")
    return "e2fsprogs-" + cc, dict(passed=result["passed"], canonical_sha256=pins,
                                    driver_sha256=digest(driver), report_sha256=digest(out))


def file_less_suite(name, cc, elf, stage, baseline):
    if name == "file":
        from preview_file_compression_headers import commands
        proof = "file-compression-header-multicall.json"
        field = "public_command_comparisons"
        pins = {"file": baseline["binaries"][cc]["sha256"],
                "magic.mgc": baseline["compiled_magic_database"]["sha256"]}
    else:
        from preview_less_message_catalog import commands
        proof = "less-checked-catalog-multicall.json"
        field = "command_suites"
        pins = {tool: row["sha256"] for tool, row in baseline["binaries"][cc].items()}
    expected = json.loads((ROOT / "evidence" / proof).read_bytes())
    result = commands(elf, stage, compilers=(cc,))
    reports = {mode: digest(stage / mode / (cc + ".json")) for mode in ("applet", "subcommand")}
    counts = result[field]
    if counts != {mode + "-" + cc: expected[field][mode + "-" + cc] for mode in reports}:
        raise ValueError(f"incomplete {name} {cc} command suite")
    if name == "less" and (result["help_output_sha256"] != expected["help_output_sha256"]
                           or result["help_commands"] != 3 * len(expected["help_output_sha256"])):
        raise ValueError("Less catalog overrides differ")
    return name + "-" + cc, dict(passed=sum(counts.values()), canonical_sha256=pins,
                                 driver_sha256=digest(ROOT / "tests" / (name + "-oracle-differential.py")),
                                 report_sha256=reports, **result)


def inetutils_suite(cc, elf, stage, baseline):
    import runpy
    source = Path("/rustbox-inetutils") / ("oracle-" + cc)
    tools = runpy.run_path(str(ROOT / "tests/inetutils-oracle-differential.py"))["EXECUTABLES"]
    expected = baseline["binaries"][cc]
    pins = {name: digest(source / relative) for name, relative in tools.items()}
    if pins != {name: row["sha256"] for name, row in expected.items()}:
        raise ValueError(f"Inetutils {cc} canonical programs differ")
    driver = ROOT / "tests/inetutils-multicall-differential.py"
    report = stage / "commands.json"
    subprocess.run([sys.executable, "-B", driver, "--canonical-root", source,
                    "--rustbox", elf, "--output", report], check=True)
    actual = json.loads(report.read_bytes())
    previous = json.loads((ROOT / "evidence/inetutils-2.8-multicall.json").read_bytes())["differential"]
    if (any(actual[k] != previous[k] for k in ("cases", "passed", "applets", "dispatch_aliases"))
            or actual["cases"] != actual["passed"] or actual["applets"] != len(pins)):
        raise ValueError(f"incomplete Inetutils {cc} command comparison")
    return "inetutils-" + cc, dict(passed=actual["passed"], canonical_sha256=pins,
                                    driver_sha256=digest(driver), report_sha256=digest(report))


def run_suite(package, cc, elf, stage, batches=(), checkpoints=None):
    stage.mkdir()
    if package in grouped_package_commands.PACKAGES:
        return grouped_package_commands.run(package, cc, elf, stage)
    if package in SMALL_PACKAGES:
        return run_batches(package, cc, elf, stage, batches, checkpoints=checkpoints)
    name = package.split("-")[0]
    baseline = json.loads((ROOT / "evidence" / (package + "-oracle.json")).read_bytes())
    directory = ROOT / "work/analysis" / package / "oracle"
    if name in ("file", "less"):
        return file_less_suite(name, cc, elf, stage, baseline)
    if name == "inetutils":
        return inetutils_suite(cc, elf, stage, baseline)
    if name == "gzip":
        from preview_gnu_errno import commands
        results = commands(name, elf, stage, compilers=(cc,))["commands"]
        modes = ("applet", "subcommand")
        prior = json.loads((ROOT / "evidence/gnu-errno-multicall.json").read_bytes())["public"]["gzip"]["commands"]
        if results != {key: prior[key] for key in (mode + "-" + cc for mode in modes)}:
            raise ValueError(f"incomplete canonical GNU gzip comparisons for {cc}")
        pins = {tool: row["sha256"] for tool, row in baseline["installed_surface"]["artifacts"][cc].items()}
        reports = {mode: digest(stage / mode / (cc + ".json")) for mode in modes}
        return "gzip-" + cc, dict(passed=sum(results.values()), canonical_sha256=pins, report_sha256=reports,
                                  driver_sha256=digest(ROOT / "tests/gzip-oracle-differential.py"))
    if name == "iproute2":
        from preview_routing_protocols import commands
        cc_name = "clang-18" if cc == "clang" else cc
        proof = json.loads((ROOT / "evidence/iproute2-routing-protocol-multicall.json").read_bytes())
        current = commands(elf, stage, compilers=(cc_name,))
        observed, expected = current["canonical"][cc_name], proof["canonical"][cc_name]
        if (any(current[k] != proof[k] for k in ("public_names", "routel_source_sha256", "differential_driver_sha256"))
                or any(observed[k] != expected[k] for k in ("canonical_sha256", "cases_per_mode", "modes", "filter_status"))):
            raise ValueError(f"IPRoute2 canonical programs or command suite differ for {cc}")
        return "iproute2-" + cc, dict(passed=observed["cases_per_mode"] * len(observed["modes"]),
                                     **observed, driver_sha256=current["differential_driver_sha256"])
    if name == "e2fsprogs":
        return e2fs_suite(cc, elf, stage, baseline, directory)
    prepare = installed.prepare if name in installed.PACKAGES else prepare_programs
    args, pins, expected = prepare(name, cc, elf, stage, baseline, directory)
    driver = ROOT / "tests" / (name + "-oracle-differential.py")
    out = stage / f"{name}-{cc}.json"
    print(f"Checking {package} against {cc}", flush=True)
    subprocess.run([sys.executable, driver, *args, "--output", out], check=True)
    data = json.loads(out.read_bytes())
    passed = data.get("passed", data.get("comparisons") if data.get("gcc_clang_exact") else None)
    if not expected or passed != expected:
        raise ValueError(f"incomplete {name} {cc} differential")
    return name + "-" + cc, dict(passed=passed, canonical_sha256=pins, report_sha256=digest(out), driver_sha256=digest(driver))


def changed_packages(selection):
    return {Path(key).parts[2] for key, row in selection["archives"].items()
            if row["pilot"]["candidate_sha256"] != row["pilot"]["control_sha256"]}


def check_bounded_parsers(selected, elf, root):
    results = {}
    for key, entry in selected["archives"].items():
        parser = entry["pilot"].get("bounded_parser")
        if parser is None:
            continue
        package = Path(key).parts[2]
        if package == "diffutils-3.12":
            from build_diff_script_runs import HELPER
            from preview_diff_script_runs import commands
            baseline_path = ROOT / "evidence/diff-bounded-script-archive-and-baseline.json"
            baseline = json.loads(baseline_path.read_bytes())["baseline"]
            current = commands(elf)
            fields = ("script_cases", "commands_per_case", "outcome_sha256")
        elif package == "curl-8.23.0":
            from build_curl_scheme_lookup import HELPER
            from preview_curl_scheme_lookup import public_commands
            baseline_path = ROOT / "evidence/curl-byte-scheme-command-baseline.json"
            baseline = json.loads(baseline_path.read_bytes())
            stage = root / "curl-scheme-cases"
            stage.mkdir()
            current = public_commands(elf, stage)
            fields = ("public_cases", "commands_per_case", "observed_sha256")
        else:
            raise ValueError(f"missing bounded parser oracle for {package}")
        if parser["helper_sha256"] != digest(HELPER) or any(current[k] != baseline[k] for k in fields):
            raise ValueError(f"bounded {package} differs from its canonical command baseline")
        results[package] = dict(baseline_sha256=digest(baseline_path), **{k: current[k] for k in fields})
        if "bounded_cmp" in entry["pilot"]:
            from build_cmp_buffers import HELPER as cmp_helper
            from check_cmp_buffers import commands as cmp_commands, verify_baseline
            if package != "diffutils-3.12" or digest(cmp_helper) != entry["pilot"]["bounded_cmp"]["helper_sha256"]:
                raise ValueError("unexpected bounded cmp archive or helper")
            observed = cmp_commands(elf)
            results[package]["cmp_buffers"] = dict(baseline_sha256=verify_baseline(observed), **observed)
    return results


def private_filesystem_group(selection):
    from test_e2fs_private_export_commands import CASES
    engines = set()
    for item in selection["archives"].values():
        row = item["pilot"]
        while row:
            if "private_engine_exports" in row:
                engines.add(row["private_engine_exports"]["engine"])
                break
            row = row.get("ffi_parent") or row.get("closed_inline_parent")
    return CASES.keys() <= engines


def verify_private_filesystem(result, elf_hash):
    baseline = json.loads((ROOT/"evidence/e2fsprogs-private-exports-filesystem-control.json").read_bytes())
    statuses = lambda receipt: {name:case["status"] for name,case in receipt["cases"].items()}
    if (result.get("binary_sha256") != elf_hash or result["driver_sha256"] != digest(ROOT/"scripts/test_e2fs_private_export_commands.py")
            or any(result[k] != baseline[k] for k in ("driver_sha256","comparisons","canonical_sha256"))
            or statuses(result) != statuses(baseline) or len(result["cases"]) != result["comparisons"]):
        raise ValueError("E2fsprogs filesystem comparisons differ from the verified control coverage")


def static_link_checksum(report, selected, side):
    static = ROOT / "evidence/static-multicall-production-coreutils.json"
    reference = json.loads(static.read_bytes())["link"]
    link = report[side]["link"]
    if (report["static_control_evidence_sha256"] != digest(static)
            or report["parent"]["link"]["sha256"] != reference["elf_sha256"]
            or link["coreutils_support"] != reference["coreutils_support"]
            or any(report[name]["archive_sha256"] != {k: item["pilot"][field] for k, item in selected["archives"].items()}
                   for name, field in (("parent", "control_sha256"), ("candidate", "candidate_sha256")))
            or link["returncode"] or link["interpreter"] or link["direct_needed"]):
        raise ValueError("unqualified static control or executable")
    return link["sha256"]


def check(elf, selection, comparison, *, side="candidate", changed_only=False, checkpoints=None):
    report = json.loads(comparison.read_bytes())
    selected = json.loads(selection.read_bytes())
    if "glibc_baseline" in report:
        from prepare_static_glibc_sysroot import MANIFEST
        if side != "candidate":
            raise ValueError("select the original static receipt to check its parent")
        baseline = report["glibc_baseline"]
        baseline_sha = static_link_checksum(baseline, selected, "candidate")
        link = report[side]["link"]
        pins = json.loads(MANIFEST.read_bytes())
        gss = ROOT / "evidence/static-glibc-sysroot-gss.json"
        if (baseline_sha != report["old_static_sha256"]
                or baseline["selection_sha256"] != report["selection_sha256"]
                or report[side]["archive_sha256"] != baseline[side]["archive_sha256"]
                or link["coreutils_support"] != baseline[side]["link"]["coreutils_support"]
                or link["kerberos_inputs"] != baseline[side]["link"]["kerberos_inputs"]
                or link["glibc_manifest_sha256"] != digest(MANIFEST) or link["gss_comparisons_sha256"] != digest(gss)
                or link["glibc_map"]["libc.a"] != pins["prepared_libc_sha256"]
                or link["glibc_map"]["libresolv.a"] != pins["glibc"]["libresolv.a"]
                or link["returncode"] or link["interpreter"] or link["direct_needed"]):
            raise ValueError("static libc variant differs from its qualified compiler or linker inputs")
        checksum = link["sha256"]
    elif "static_control_evidence_sha256" in report:
        checksum = static_link_checksum(report, selected, side)
    else:
        checksum = report[side]["sha256"]
    if report["selection_sha256"] != digest(selection) or checksum != digest(elf):
        raise ValueError("selection, link and executable must match")
    groups = changed_packages(selected) if changed_only else {Path(k).parts[2] for k in selected["archives"]}
    if not groups:
        raise ValueError("no packages selected")
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        local = root / "rustbox"
        shutil.copy2(elf, local)
        if digest(local) != checksum:
            raise ValueError("staged ELF changed")
        results = {}
        small = groups & SMALL_PACKAGES.keys()
        if small:
            # Some canonical harnesses switch to nobody before invoking the ELF.
            root.chmod(0o755)
        for package in sorted(small):
            batches = {batch_name(key) for key, item in selected["archives"].items()
                       if Path(key).parts[2] == package and (not changed_only or item["pilot"]["control_sha256"] != item["pilot"]["candidate_sha256"])}
            if None in batches:
                raise ValueError("unrecognized small archive in grouped link")
            # lsns enumerates this container's other processes during comparisons.
            for cc in ("gcc", "clang"):
                key, data = run_suite(package, cc, local, root / (package + "-" + cc), batches, checkpoints)
                results[key] = data
        with ThreadPoolExecutor(max_workers=2) as workers:
            jobs = [workers.submit(run_suite, package, cc, local, root / (package + "-" + cc))
                    for package in sorted(groups - small) for cc in ("gcc", "clang")]
            results.update(job.result() for job in jobs)
        filesystem = None
        if "e2fsprogs-1.47.4" in groups and private_filesystem_group(selected):
            from test_e2fs_private_export_commands import compare as filesystem_commands
            filesystem = filesystem_commands(local)
            verify_private_filesystem(filesystem, checksum)
        parsers = check_bounded_parsers(selected, local, root)
        from grouped_owned_routes import engines, public_checks
        owned = public_checks(selected, local, root / "owned-routes") if engines(selected) else None
    result = dict(binary_sha256=checksum, side=side, selection_sha256=digest(selection), suites=results,
                  comparisons=sum(r["passed"] for r in results.values()))
    if filesystem:
        result["private_e2fsprogs_filesystem"] = filesystem
    if parsers:
        result["bounded_parsers"] = parsers
    if owned:
        result["owned_route_tables"] = owned
    return result



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("elf", "selection", "comparison", "output"):
        parser.add_argument(field, type=Path)
    parser.add_argument("--side", choices=["parent", "candidate"], default="candidate")
    parser.add_argument("--changed-only", action="store_true", help="exercise packages with byte-changing archives")
    a = parser.parse_args()
    write_result(a.output, check(a.elf.resolve(), a.selection, a.comparison, side=a.side, changed_only=a.changed_only,
                                 checkpoints=a.output.parent / "command-batches"))
