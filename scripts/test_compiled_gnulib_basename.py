#!/usr/bin/env python3
"""Exercise the public GNU path functions from exact cold Rust archives on guarded buffers."""
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
import fcntl
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from test_gnulib_basename import CASES, FIXTURE, inputs
from verify_unused_type_rebase import ROOT, digest, read, write_result


def compare(package, archive):
    directory, source, hashes = inputs(package)
    archive = archive.resolve()
    wrapper = FIXTURE.with_name("archive.c")
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "upstream.inc").write_bytes(source)
        oracle, exe = root / "canonical.o", root / "compare"
        subprocess.run(["gcc", "-O2", "-D_GNU_SOURCE", "-DDOUBLE_SLASH_IS_DISTINCT_ROOT=0",
                        "-Dlast_component=native_last_component", "-Dbase_len=native_base_len", "-I" + str(root),
                        "-I" + str(directory), "-c", FIXTURE, "-o", oracle], check=True)
        # Optimized Rust archives can alias a public function to a section with a different name.
        symbols = ("last_component", "base_len")
        trace = subprocess.run(["gcc", "-O2", "-Wl,--gc-sections", *["-Wl,--trace-symbol=" + s for s in symbols],
                                oracle, wrapper, archive, "-lm", "-lpthread", "-ldl", "-o", exe],
                               check=True, capture_output=True, text=True).stderr
        selected = {}
        for symbol in symbols:
            pattern = rf"(?m){re.escape(str(archive))}\(([^)]+)\): definition of {symbol}$"
            match = re.findall(pattern, trace)
            if len(match) != 1:
                raise ValueError(f"GNU linker trace does not identify one cold input for {symbol}: {trace}")
            selected[symbol] = match[0]
        for command in ([exe], ["valgrind", "--quiet", "--error-exitcode=121", exe]):
            if int(subprocess.check_output(command)) != CASES:
                raise ValueError("incomplete GNU path archive comparison")
    return dict(**hashes, archive_sha256=digest(archive), objects=selected, fixture_sha256=digest(FIXTURE),
                wrapper_sha256=digest(wrapper), cases=CASES, memcheck=CASES)


def batch(selection, keys, cache, output):
    records = read(selection)["archives"]
    results = {}
    cache.mkdir(exist_ok=True, parents=True)
    runner = digest(Path(__file__))
    for key in keys:
        row = records[key]
        archive = ROOT / row["directory"] / Path(key).name
        package = Path(key).parts[2]
        sha = digest(archive)
        if key in results or sha != row["pilot"]["candidate_sha256"]:
            raise ValueError("duplicate or changed archive in GNU path command group")
        hashes = inputs(package)[2]
        path = cache / f"{sha}-{runner[:16]}-{hashes['source_sha256'][:16]}-{digest(FIXTURE)[:16]}-{digest(FIXTURE.with_name('archive.c'))[:16]}.json"
        with path.with_suffix(".lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not path.exists():
                write_result(path, compare(package, archive))
            item = read(path)
        if (item["archive_sha256"] != sha or item["fixture_sha256"] != digest(FIXTURE)
                or item["wrapper_sha256"] != digest(FIXTURE.with_name("archive.c"))
                or item["cases"] != CASES or item["memcheck"] != CASES or set(item["objects"]) != {"base_len", "last_component"}
                or not all(item.get(k) == v for k, v in hashes.items())):
            raise ValueError("retained GNU path test differs from the current group")
        results[key] = item
    write_result(output, dict(selection_sha256=digest(selection), driver_sha256=runner, archives=results))


def verify_group(physical, keys):
    """Invoke the canonical C harness on exactly the candidate archives in a verified selection."""
    cache = ROOT / "work/analysis/gnu-basename-slices/compiled"
    cache.mkdir(exist_ok=True, parents=True)
    select = physical / "selection.json"
    output = physical / "basename-archive-tests.json"
    subprocess.run(["docker", "run", "--rm", "--pull", "never", "--network", "none", "--platform", "linux/amd64",
                    "-v", f"{ROOT}:/work:ro", "-v", f"{physical.resolve()}:/results", "-v", f"{cache}:/cache",
                    "-w", "/work", "rustbox-e2fsprogs:2026-11-24", "python3", "-B",
                    "scripts/test_compiled_gnulib_basename.py", "batch", "/results/selection.json", "/cache",
                    "/results/basename-archive-tests.json", *sorted(keys)], check=True)
    data = read(output)
    if data["selection_sha256"] != digest(select) or set(data["archives"]) != set(keys):
        raise ValueError("compiled path tests belong to another link selection")
    return data


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    direct = modes.add_parser("archive")
    direct.add_argument("package")
    direct.add_argument("archive", type=Path)
    direct.add_argument("output", type=Path)
    group = modes.add_parser("batch")
    for name in ("selection", "cache", "output"):
        group.add_argument(name, type=Path)
    group.add_argument("keys", nargs="+")
    args = cli.parse_args()
    if args.mode == "archive":
        write_result(args.output, compare(args.package, args.archive))
    else:
        batch(args.selection, args.keys, args.cache, args.output)
