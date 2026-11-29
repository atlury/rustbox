#!/usr/bin/env python3
"""Relink a qualified pointer-reduced archive selection with the tested static providers."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
from pathlib import Path
from shutil import copy2, copytree
from tempfile import TemporaryDirectory

from grouped_engine_control import BUILD
from preview_cargo_multicall import staged_arguments
from probe_multicall_static_link import probe
from qualify_projected_archives import checked_executable
from qualify_unused_type_batch import prepare_selected_inputs
from verify_unused_type_rebase import ROOT, digest, read, write_result

STATIC = ROOT / "evidence/static-multicall-production-coreutils.json"
NAME = "static-namespaced-complete"


def link(control, log, group, providers, kerberos, abi, output):
    source = group / "selection.json"
    verified = group / "verified.json"
    selected, commands = checked_executable(control, source, verified, group / "linked/rustbox")
    pins, selection, prepare, direct, repeated = prepare_selected_inputs(control, log, source)
    canonical = read(STATIC)["link"]
    if (canonical["compiler_control_sha256"] != sha256(pins).hexdigest()
            or canonical["gss_comparisons_sha256"] != digest(abi)):
        raise ValueError("static baseline and archive selection require different controls or GSS providers")
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(output)
    sides = {}
    with TemporaryDirectory() as scratch, TemporaryDirectory(dir=output.parent) as tmp:
        product = Path(tmp) / "group"
        product.mkdir()
        for side, hash_key in (("parent", "control_sha256"), ("candidate", "candidate_sha256")):
            stage = Path(scratch) / side
            objects, changed, metadata = prepare(side, stage)
            if metadata["archive_sha256"] != {k: v["pilot"][hash_key] for k, v in selected.items()}:
                raise ValueError(f"staged {side} archives differ from the canonically tested inputs")
            def arguments(argv):
                return staged_arguments(argv, BUILD, side, stage, objects, changed, direct, repeated)
            rc = probe(control, log, providers, stage / "static", True, True, kerberos, abi,
                       stage_arguments=arguments, production_coreutils=True)
            report = read(stage / "static" / (NAME + ".json"))
            if rc or report["undefined_symbols"] or report["duplicate_definitions"]:
                tail = (stage / "static" / (NAME + ".log")).read_text(errors="replace")[-2000:]
                raise ValueError(f"{side} static link failed with status {rc}: {tail}")
            if side == "parent" and report["sha256"] != canonical["elf_sha256"]:
                rejected = output.with_name(output.name + "-rejected-parent-" + report["sha256"])
                if not rejected.exists():
                    copytree(stage / "static", rejected)
                raise ValueError(f"static parent {report['sha256']} differs from {canonical['elf_sha256']}; "
                                 f"link evidence retained in {rejected}")
            for k in ("prepared_provider_sha256", "kerberos_inputs", "gss_system_inputs", "linker_command_sha256", "coreutils_support"):
                if report[k] != canonical[k]:
                    raise ValueError(f"static {side} {k} differ from the qualified control")
            sides[side] = dict(link=report, archive_sha256=metadata["archive_sha256"])
            if side == "candidate":
                elf = stage / "static" / (NAME + ".elf")
                # The scratch filesystem and the publication directory may be different mounts.
                target = product / "rustbox"
                copy2(elf, target)
                if digest(target) != report["sha256"]:
                    raise ValueError("published static executable differs from its linker output")
        if source.read_bytes() != selection or control.read_bytes() != pins:
            raise ValueError("compiler selection changed during the static link")
        write_result(product / "comparison.json", dict(**sides, selection_sha256=digest(source),
                     tested_dynamic_sha256=commands["binary_sha256"], dynamic_evidence_sha256=digest(verified),
                     static_control_evidence_sha256=digest(STATIC)))
        product.rename(output)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "linker_log", "group", "providers", "kerberos", "abi", "output"):
        cli.add_argument(name, type=Path)
    a = cli.parse_args()
    link(a.control, a.linker_log, a.group, a.providers, a.kerberos, a.abi, a.output)
