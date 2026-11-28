"""Check generator, XZ, Procps and pkgconf archive substitutions through their public commands."""
# SPDX-License-Identifier: GPL-3.0-or-later
import fcntl
import json
from pathlib import Path
import subprocess
import sys

from check_cargo_private_inlines import ROOT, digest

PACKAGES = {"bison-3.8.2", "flex-2.6.4", "m4-1.4.21", "pkgconf-3.0.11", "procps-ng-4.0.7", "xz-5.8.4"}


def run(package, cc, elf, stage):
    name = package.rsplit("-", 1)[0]
    def evidence(file):
        return json.loads((ROOT / "evidence" / (file + ".json")).read_bytes())
    baseline = evidence(package + "-oracle")
    oracle = ROOT / "work/analysis" / package / "oracle"
    pins, reports, drivers = {}, {}, {}
    def pin(path, expected):
        if digest(path) != expected:
            raise ValueError(f"canonical {package} input differs for {cc}: {path.name}")
        pins[path.name] = expected
    def check(driver, args):
        source = ROOT / "tests" / (driver + ".py")
        out = stage / (driver + ".json")
        subprocess.run([sys.executable, source, *args, "--output", out], check=True)
        drivers[driver] = digest(source)
        reports[driver] = digest(out)
        return json.loads(out.read_bytes())

    installed = oracle / (cc + "-root/usr/bin")
    if name in ("bison", "flex", "xz"):
        for program, checksum in evidence("grouped-generator-compressor-oracles")[package][cc].items():
            pin(installed / program, checksum)
    if name == "bison":
        from preview_bison_literal_lengths import commands
        # Both drivers inspect /tmp for leaked Bison resource directories.
        # Keep one compiler's live parser generation out of the other's audit.
        with (stage.parent / ".bison-command-suite.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            modes = commands(elf, stage, compilers=(cc,))["canonical"]
        expected = evidence("bison-literal-length-multicall")["canonical"]
        for mode in ("applet", "subcommand"):
            if modes[mode][cc] != expected[mode][cc]:
                raise ValueError(f"generated Bison or yacc outputs changed for {mode}/{cc}")
            for suffix in ("", "-yacc"):
                reports[mode + suffix] = digest(stage / mode / (cc + suffix + ".json"))
        count = sum(mode[cc]["bison_cases"] + mode[cc]["yacc_cases"] for mode in modes.values())
        for driver in ("bison-oracle-differential", "bison-yacc-frontend"):
            drivers[driver] = digest(ROOT / "tests" / (driver + ".py"))
    elif name == "pkgconf":
        from preview_pkgconf_ctype import commands
        observed = commands(elf, stage, compilers=(cc,))["commands"]
        expected = evidence("pkgconf-ctype-multicall")["commands"]
        if observed != {mode + "-" + cc: expected[mode + "-" + cc] for mode in ("applet", "subcommand")}:
            raise ValueError(f"incomplete pkgconf command suite for {cc}")
        for program, row in baseline["binaries"].items():
            if program.endswith("-" + cc):
                pin(oracle / program, row["sha256"])
        count = sum(observed.values())
        drivers["pkgconf-differential"] = digest(ROOT / "tests/pkgconf-differential.py")
        reports.update({mode:digest(stage / (mode + ".json")) for mode in observed})
    elif name == "m4":
        binary = oracle / ("m4-" + cc)
        pin(binary, baseline["artifacts"][cc]["sha256"])
        report = check("m4-differential", ["--canonical", binary, "--hybrid", elf])
        if report != evidence("m4-1.4.21-hybrid")["behavior"]["differential"]:
            raise ValueError(f"M4 macro expansion differs for {cc}")
        count = report["comparisons"]
    elif name == "flex":
        binary = installed / "flex"
        dispatch = stage / "flex"
        dispatch.symlink_to(elf)
        source = ROOT / "work/upstream" / package
        report = check("flex-oracle-differential", ["--gcc", binary, "--clang", dispatch, "--source", source])
        front = check("flex-hybrid-frontends", ["--canonical", binary, "--hybrid", elf, "--source", source])
        if (report["generated_scanners"] != baseline["differential"]["generated_scanners"]
                or report["passed"] != baseline["differential"]["cases"]
                or front["passed"] != evidence(package + "-multicall")["frontends"]["cases"]):
            raise ValueError(f"Flex generated scanner or frontend count differs for {cc}")
        count = report["passed"] + front["passed"]
    elif name == "xz":
        inventory = baseline["inventory"]
        upstream = stage / "canonical"
        dispatch = stage / "commands"
        upstream.mkdir()
        dispatch.mkdir()
        for program in inventory["public_names"]:
            if program in inventory["physical_c_executables"]:
                pin(installed / program, baseline["binaries"][cc][program]["sha256"])
            (upstream / program).symlink_to(installed / program)
            (dispatch / program).symlink_to(elf)
        pager = ROOT / "work/analysis/less-710/oracle/gcc/less"
        pin(pager, evidence("less-710-oracle")["binaries"]["gcc"]["less"]["sha256"])
        (upstream / "less").symlink_to(pager)
        report = check("xz-oracle-differential", ["--gcc-directory", upstream, "--clang-directory", dispatch])
        if report["passed"] != baseline["behavior"]["differential"]["cases"]:
            raise ValueError(f"incomplete XZ command comparison for {cc}")
        count = report["passed"]
    elif name == "procps-ng":
        compiler = "gcc" if cc == "gcc" else "clang-18"
        directory = Path("/rustbox-procps") / ("programs-" + compiler)
        libraries = directory.parent / ("oracle-" + compiler) / "library/.libs"
        for program, row in baseline["binaries"][cc].items():
            pin(directory / program, row["sha256"])
        report = check("procps-oracle-differential", ["--gcc-root", directory, "--gcc-library", libraries,
                       "--clang-root", stage / "commands", "--clang-library", stage / "libraries", "--clang-multicall", elf])
        if report["passed"] != baseline["differential"]["cases"] or report["programs"] != len(pins):
            raise ValueError(f"incomplete Procps command comparison for {cc}")
        count = report["passed"]
    else:
        raise ValueError(f"unsupported package {package}")
    return name + "-" + cc, dict(passed=count, canonical_sha256=pins, report_sha256=reports, driver_sha256=drivers)
