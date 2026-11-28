"""Use previously reproduced GNU Inetutils namespace archives for the grouped link control."""
# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path

from check_cargo_private_inlines import ROOT, digest
from preview_cargo_multicall import COMMAND_SHA
from verify_unused_type_rebase import read

BUILD = Path("/rustbox-coreutils/canonical-clang-no-security-compdb")
CONTROL_VOLUME = "rustbox-optimized-dsfield-97ea665cc595e04d"
REFERENCE = ROOT / "evidence/inetutils-grouped-link-and-commands.json"


def installed_inputs(source, release, control_hash, build=BUILD):
    """Check each mapped input against the independent 26-archive reproduction."""
    proof = read(REFERENCE)
    if proof["control_release_sha256"] != control_hash:
        return None
    if proof["linker_arguments_sha256"] != COMMAND_SHA:
        raise ValueError("Inetutils archive proof belongs to a different linker command")
    key = str(source.relative_to(ROOT))
    name = source.name.removeprefix("lib").removesuffix("_audit.a")
    row = proof["archives"][name]
    expected = [source.name]
    if name == "telnet":
        boundary = Path("/rustbox-inetutils/normalized-clang/lib/libgnu_a-printf-args.o")
        if proof["telnet_source_boundary_sha256"] != release["source_library_sha256"][str(boundary)] or digest(boundary) != proof["telnet_source_boundary_sha256"]:
            raise ValueError("unexpected telnet printf boundary")
        expected.append(boundary.name)
    if (row["source_sha256"] != release["source_library_sha256"][key] or digest(source) != row["source_sha256"]
            or row["symbols"] != len(release["inetutils_namespaced_symbols"][name])
            or set(expected) != set(row["mapped_sha256"])):
        raise ValueError(f"Inetutils {name} source or ABI differs from its checked production inputs")
    files = []
    for member in expected:
        relative = Path("src/.rustbox-inetutils") / name / member
        actual = digest(build / relative)
        if actual != row["mapped_sha256"][member]:
            raise ValueError(f"Inetutils {name} control slot {member} is {actual}, expected {row['mapped_sha256'][member]}")
        files.append((relative, build / relative))
    return files


def adapter(source, release, control_hash, regenerate):
    files = installed_inputs(source, release, control_hash)
    if files is None:
        return regenerate

    def namespace(path, residues, link, stage):
        if path != source:
            return regenerate(path, residues, link, stage)
        if residues:
            raise ValueError("unexpected Inetutils package residue")
        staged = []
        for relative, installed in files:
            target = stage / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.symlink_to(installed)
            staged.append(target)
        return staged[0], staged[1:]

    return namespace
