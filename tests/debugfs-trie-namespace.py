#!/usr/bin/env python3
"""Exercise the missing private Unicode symbol check on actual debugfs archives."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from check_cargo_private_inlines import digest
from link_rustbox_multicall import namespace_e2fsprogs_programs
from preview_e2p_error_names import check_engine_symbols


def check(control, folders):
    version = json.loads((ROOT / "batches/e2fsprogs-unicode-symbols.json").read_bytes())["trie"]["debugfs"]
    symbol, = version["added"]
    release = json.loads(control.read_bytes())
    reports = {}
    with TemporaryDirectory() as scratch:
        stage = Path(scratch)
        unresolved = stage / "reference.o"
        subprocess.run(["cc", "-x", "c", "-c", "-o", unresolved, "-"], check=True,
                       input=f"extern void {symbol}(void); void call(void) {{ {symbol}(); }}".encode())
        controls = {}

        def names(path, subdir):
            _, symbols = namespace_e2fsprogs_programs({"debugfs": path}, subdir, programs=["debugfs"])
            return symbols

        for i, folder in enumerate(folders):
            row = json.loads((folder / "pilot.json").read_bytes())
            original = ROOT / row["archive"]
            candidate = folder / original.name
            if (original.name != "libdebugfs_audit.a" or
                    not release["source_library_sha256"][row["archive"]] == digest(original) == row["control_sha256"]
                    or digest(candidate) != row["candidate_sha256"]):
                raise ValueError("invalid debugfs source or archive receipt")
            # Compare the actual binutils inventories before runtime coalescing.
            if original not in controls:
                controls[original] = names(original, stage / str(i) / "before")
            before = controls[original]
            after = names(candidate, stage / str(i) / "after")
            detail = check_engine_symbols(before, after, row, candidate)
            assert detail == {"debugfs_absent_private_trie_symbol": symbol}
            for actual, receipt, probe in ((after, None, candidate), (after, row, unresolved),
                    (dict(after, debugfs=after["debugfs"] + ["extra_c_export"]), row, candidate),
                    (after, dict(row, control_sha256="different"), candidate),
                    (dict(after, another_engine=[]), row, candidate)):
                try:
                    check_engine_symbols(before, actual, receipt, probe)
                except ValueError:
                    pass
                else:
                    raise AssertionError("accepted an unrelated symbol change or an unresolved reference")
            reports[row["candidate_sha256"]] = dict(symbols_before=len(before["debugfs"]),
                symbols_after=len(after["debugfs"]), compiler_sources_sha256=row["candidate_sources_sha256"],
                cold_receipt_sha256=digest(folder / "pilot.json"), **detail)
    return dict(control_sha256=digest(control), control_archive_sha256=version["after"], candidates=reports)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("control", type=Path)
    cli.add_argument("cold", nargs="+", type=Path)
    args = cli.parse_args()
    print(json.dumps(check(args.control, args.cold), indent=2, sort_keys=True))
