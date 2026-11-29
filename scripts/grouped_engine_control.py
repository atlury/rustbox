"""Reuse reproduced binutils outputs from the pinned read-only multicall build."""
# SPDX-License-Identifier: GPL-3.0-or-later
import fcntl
import json
import subprocess
from pathlib import Path

from check_cargo_private_inlines import ROOT, digest

BUILD = Path("/rustbox-coreutils/canonical-clang-no-security-compdb")
ROUTING_REPRODUCTION = ROOT / "evidence/reproduced-iproute2-link-inputs.json"
REFERENCE = ROOT / "evidence/paired-engine-namespace-reuse.json"


def installed_control(release, checksum, family, *, reference=REFERENCE, build=BUILD):
    if family == "iproute2" and reference == REFERENCE and ROUTING_REPRODUCTION.is_file():
        newer = json.loads(ROUTING_REPRODUCTION.read_bytes())
        if newer["compiler_control_sha256"] == checksum:
            reference = ROUTING_REPRODUCTION
    proof = json.loads(reference.read_bytes())
    if proof["compiler_control_sha256"] != checksum:
        return None
    verified = proof["engines"][family]
    symbols = release[family + "_namespaced_symbols"]

    def lookup(name, source, input_hash):
        row = verified.get(name)
        if row is None or row["input_sha256"] != input_hash:
            return None
        if source.name != f"lib{name}_audit.a" or row["symbols"] != len(symbols[name]):
            raise ValueError(f"{family}/{name} control name or symbol inventory changed")
        slot = Path("src/.rustbox-" + family) / name / source.name
        actual = build/slot
        if digest(actual) != row["linked_archive_sha256"]:
            raise ValueError(f"{family}/{name} installed namespace archive changed")
        return slot, actual, symbols[name]

    return lookup

def _routing_mounts(control, volume):
    """Bind independently reproduced archives over the corresponding slots in the read-only volume."""
    from grouped_inetutils_control import CONTROL_VOLUME
    if volume != CONTROL_VOLUME or not ROUTING_REPRODUCTION.is_file():
        return []
    proof = json.loads(ROUTING_REPRODUCTION.read_bytes())
    if digest(control) != proof["compiler_control_sha256"]:
        return []
    from preview_cargo_multicall import COMMAND_SHA
    if proof["linker_command_sha256"] != COMMAND_SHA or json.loads(control.read_bytes())["binary"]["sha256"] != proof["binary_sha256"]:
        raise ValueError("IPRoute2 slot recovery requires the exact proved control link")
    cache = ROOT/"work/analysis/combined-ffi-progress/iproute2-control-inputs"
    cache.parent.mkdir(parents=True,exist_ok=True)
    with cache.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if not cache.exists():
            subprocess.run(["docker","run","--rm","--network","none","--platform","linux/amd64",
                            "-v",f"{ROOT}:/work:ro","-v",f"{cache.parent}:/results",
                            "-v",volume+":/rustbox-coreutils:ro","-w","/work","rustbox-e2fsprogs:2026-11-24",
                            "python3","-B","scripts/reproduce_iproute2_link_inputs.py",
                            str(control.resolve().relative_to(ROOT)),str(Path("/results")/cache.name),
                            "--restore",str(ROUTING_REPRODUCTION.relative_to(ROOT))],check=True)
        mounts = []
        for name,row in proof["reconstructed"].items():
            filename = f"lib{name}_audit.a"
            slot = Path("src/.rustbox-iproute2")/name/filename
            candidate = cache/filename
            if (row["slot"] != str(slot) or not row["members"] or
                    not digest(candidate)==row["rebuilt_sha256"]==proof["engines"]["iproute2"][name]["linked_archive_sha256"]):
                raise ValueError(f"incorrect recovered IPRoute2 input for {name}")
            mounts += ["-v",f"{candidate}:{BUILD/slot}:ro"]
        return mounts


def recovered_mounts(control, volume):
    """Restore pinned inputs needed by both static and dynamic full-control links."""
    from reproduce_gawk_link_input import control_mount
    return [*_routing_mounts(control, volume), *control_mount(control, volume)]
