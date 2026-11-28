#!/usr/bin/env python3
"""Exercise GNU printf byte output on the linked C-string literal replacement."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

from coreutils_small_20_differential import LOCALES, run

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_cargo_private_inlines import ROOT, digest
from qualify_iproute2_combined_names import write_result
from verify_unused_type_rebase import read


# Expected stdout includes data after interior NULs. All inputs are Unix argv bytes.
CASES = [
    ("raw-format", [b"\xff%s\x80", b"\xfe"], b"\xff\xfe\x80"),
    ("raw-argument", [b"%s", b"A\x80\xffZ"], b"A\x80\xffZ"),
    ("format-nul", [b"%s\\000%s", b"L", b"R"], b"L\0R"),
    ("argument-nul", [b"%b", b"L\\0000R"], b"L\0R"),
    ("octal-range", [b"%b", b"\\0377\\0000\\0200"], b"\xff\0\x80"),
    ("stop-after-nul", [b"%b%s", b"A\\0000B\\cC", b"unused"], b"A\0B"),
    ("repeated-format", [b"%s\\000", b"", b"\xff"], b"\0\xff\0"),
    ("empty-between-bytes", [b"\xfe%s\xff", b""], b"\xfe\xff"),
]


def check(link_folder, selection, canonical_root, output):
    link = read(link_folder / "comparison.json")
    elf = (link_folder / "rustbox").resolve()
    selected = read(selection)
    expected_elf = link["candidate"]["sha256"]
    if digest(elf) != expected_elf or digest(selection) != link["selection_sha256"]:
        raise ValueError("unexpected executable or compiler selection")
    key, = (k for k in selected["archives"] if Path(k).name == "libcoreutils_small_20_normalized_reachable.a")
    entry = selected["archives"][key]
    folder = ROOT / entry["directory"]
    pilot = read(folder / "pilot.json")
    if (pilot != entry["pilot"] or pilot["archive"] != key
            or digest(folder / Path(key).name) != pilot["candidate_sha256"]
            or link["candidate"]["archive_sha256"].get(key) != pilot["candidate_sha256"]):
        raise ValueError("linked printf differs from its cold archive")
    facts = pilot["ffi_passes"]["c-string-literals"]["facts"]
    if not 0 < facts["c_string_literals"] == sum(facts["modules"].values()):
        raise ValueError("missing printf literal conversions")
    inventory = read(ROOT / "evidence/small-batch-canonical-programs.json")["coreutils-small-20"]["compilers"]
    compilers = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        local = root / "rustbox"
        shutil.copy2(elf, local)
        if digest(local) != expected_elf:
            raise ValueError("staged executable differs from the linked candidate")
        for cc in ("gcc", "clang"):
            pin = inventory[cc]
            canonical = canonical_root / pin["build"] / "src/coreutils"
            checksum = digest(canonical)
            if checksum != pin["binaries"]["src/coreutils"]:
                raise ValueError(f"unexpected canonical {cc} binary")
            count = 0
            for locale in LOCALES:
                for mode in ("argv0", "explicit"):
                    for name, args, expected in CASES:
                        reference = run(canonical, root / "printf", args, mode, locale, None, root)
                        candidate = run(local, root / "printf", args, mode, locale, None, root)
                        if reference != (0, expected, b"") or candidate != reference:
                            raise ValueError((name, cc, locale, mode, reference, candidate))
                        count += 1
            compilers[cc] = dict(passed=count, canonical_sha256=checksum)
    write_result(output, dict(binary_sha256=expected_elf, selection_sha256=link["selection_sha256"],
                              comparison_sha256=digest(link_folder / "comparison.json"),
                              archive_sha256=pilot["candidate_sha256"], pilot_sha256=digest(folder / "pilot.json"),
                              conversions=facts["c_string_literals"], locales=LOCALES, modes=["argv0", "explicit"],
                              output_hex={name: expected.hex() for name, _, expected in CASES}, compilers=compilers))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("link_folder", "selection", "canonical_root", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    check(args.link_folder, args.selection, args.canonical_root, args.output)
