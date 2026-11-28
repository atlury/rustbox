#!/usr/bin/env python3
"""Check the 26 GNU Inetutils archives against their installed multicall linker slots."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_cargo_private_inlines import ROOT, digest
from link_rustbox_multicall import INETUTILS_PROGRAMS
from preview_cargo_multicall import linker_arguments
from qualify_iproute2_combined_names import write_result
from qualify_unused_type_batch import inetutils_inputs


def verify(control, link_log, output, jobs):
    release = json.loads(control.read_bytes())
    arguments = linker_arguments(link_log)
    build = Path("/rustbox-coreutils/canonical-clang-no-security-compdb")
    package = ROOT / "work/analysis/inetutils-2.8/program-translations/cargo-target/release"
    if set(release["inetutils_namespaced_symbols"]) != set(INETUTILS_PROGRAMS):
        raise ValueError("Inetutils engine inventory differs from the link control")
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)

        def check(name):
            source = package / f"lib{name}_audit.a"
            checksum = release["source_library_sha256"][str(source.relative_to(ROOT))]
            if digest(source) != checksum:
                raise ValueError(f"unexpected control archive for {name}")
            archive, objects = inetutils_inputs(source, [], release, stage)
            expected = ["libgnu_a-printf-args.o"] if name == "telnet" else []
            if archive.name != source.name or [p.name for p in objects] != expected:
                raise ValueError(f"unexpected link inputs for {name}")
            mapped = {}
            for obj in [archive, *objects]:
                installed = build / obj.relative_to(stage)
                actual = digest(obj)
                if arguments.count(str(installed)) != 1 or digest(installed) != actual:
                    raise ValueError(f"regenerated {obj.name} differs from its production slot")
                mapped[obj.name] = actual
            return name, dict(source_sha256=checksum, mapped_sha256=mapped,
                              symbols=len(release["inetutils_namespaced_symbols"][name]))

        with ThreadPoolExecutor(max_workers=jobs) as workers:
            results = dict(workers.map(check, INETUTILS_PROGRAMS))
    write_result(output, results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "link_log", "output"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    verify(args.control, args.link_log, args.output, args.jobs)
