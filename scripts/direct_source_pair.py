#!/usr/bin/env python3
"""Cold-build substitutions against the selected sources of a direct-rustc archive."""
# SPDX-License-Identifier: GPL-2.0-or-later
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from build_checked_errno import replay
from build_staged_c_strings import publish
from cargo_archive_pilot import snapshot_driver_mount
from cargo_source_parent import cargo_origin, direct_crate
from check_cargo_private_inlines import ROOT, digest
from check_e2fsprogs_dirhash_arrays import compile_staged
from e2fsprogs_foreign_declarations import staged_compiler_inputs
from iproute2_address_protocol_archive import control_view as iproute2_control
from e2fsprogs_dirhash_archives import control_view as e2fsprogs_control
from curl_manual_archive import parent_view as curl_control


def direct_receipt(link, key, transform):
    origin = cargo_origin(json.loads(link.read_bytes()), key)
    if direct_crate(origin) is None:
        raise ValueError("expected a direct-rustc archive")
    row = replay(link, key, transform=transform)
    if row.pop("cargo_archive", key) != str(origin):
        raise ValueError("direct source origin differs from the linked archive")
    return dict(row, rustc_archive=str(origin))


def mounted_pair(link, output, key, substitute, *, allow_identical, use_compiler=False, diagnose_first=False):
    release = json.loads(link.read_bytes())
    expected = release["source_library_sha256"][key]
    origin = cargo_origin(release, key)
    if direct_crate(origin) is None or not output.is_dir() or any(output.iterdir()):
        raise ValueError("expected a direct engine and an empty result directory")
    parent = iproute2_control(e2fsprogs_control(curl_control(release)))
    with TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        crate, inputs, compiler = staged_compiler_inputs(parent, origin, scratch)
        archive = scratch / origin.name

        def compile_pair(captured, sources):
            if inputs != sources.keys():
                raise ValueError("direct recipe and captured compiler inputs differ")
            for name, checksum in sources.items():
                shutil.copyfile(captured / name, crate / name)
                if digest(crate / name) != checksum:
                    raise ValueError(f"captured engine source differs for {name}")
            def edits():
                return substitute(crate, sources, compiler) if use_compiler else substitute(crate, sources)
            if diagnose_first:
                replacements, facts = edits()
                if any(digest(crate / name) != sha for name, sha in sources.items()):
                    raise ValueError("diagnostic pass changed a direct control source")
            if compile_staged(crate, inputs, compiler, archive) != expected:
                raise ValueError("cold direct control differs from the release archive")
            if not diagnose_first:
                replacements, facts = edits()
            for name, data in replacements.items():
                (crate / name).write_bytes(data)
            candidate = compile_staged(crate, inputs, compiler, archive)
            if not allow_identical and candidate == expected:
                raise ValueError("expected a changed direct archive")
            shutil.copyfile(archive, output / archive.name)
            if digest(output / archive.name) != candidate:
                raise ValueError("direct archive copy changed")
            return replacements, facts

        row = direct_receipt(link, key, compile_pair)
        row["candidate_sha256"] = digest(output / origin.name)
        (output / "pilot.json").write_text(json.dumps(row, indent=2, sort_keys=True) + "\n")


def build_pair(link, output, key, driver, arguments, transform, *, replay_from_receipt=None, prepare_stage=None, host_receipt=None):
    archive = Path(key).name
    output = output.resolve()
    raw = link.read_bytes()
    if host_receipt is not None and (replay_from_receipt is not None or host_receipt["archive"] != key
                                     or host_receipt["control_sha256"] != json.loads(raw)["source_library_sha256"][key]):
        raise ValueError("precomputed host receipt differs from the requested compiler control")
    if output.exists():
        raise FileExistsError(output)
    with TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp)
        (stage / "release.json").write_bytes(raw)
        if prepare_stage is not None:
            prepare_stage(stage)
        result = stage / "result"
        result.mkdir()
        subprocess.run(["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64",
                        "-v", f"{ROOT}:/work:ro", *snapshot_driver_mount(stage), "-v", f"{stage}:/trial", "rustbox-e2fsprogs:2026-11-24",
                        "python3", "-B", str(Path("/work/scripts") / driver), *arguments], check=True)
        cold = json.loads((result / "pilot.json").read_bytes())
        if replay_from_receipt is not None:
            transform = replay_from_receipt(cold)
        # A caller that already replayed these inputs can pass that independent
        # result. The cold Linux compiler must still reproduce the complete row.
        row = direct_receipt(link, key, transform) if host_receipt is None else host_receipt.copy()
        row["candidate_sha256"] = digest(result / archive)
        if raw != link.read_bytes() or row != cold:
            raise ValueError("direct archive or independent source replay differs")
        publish(result, output, archive)
