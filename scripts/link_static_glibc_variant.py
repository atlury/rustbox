#!/usr/bin/env python3
"""Relink a known static archive selection against the independently qualified alternate glibc."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from grouped_engine_control import BUILD
from link_static_pointer_selection import NAME
from preview_cargo_multicall import staged_arguments
from probe_multicall_static_link import probe
from qualify_projected_archives import checked_executable
from qualify_unused_type_batch import prepare_selected_inputs
from verify_unused_type_rebase import digest, read, write_result


def link(control, linker_log, group, previous, providers, kerberos, abi, bundle, output):
    selected = group / "selection.json"
    archives, commands = checked_executable(control, selected, group / "verified.json", group / "linked/rustbox")
    baseline = read(previous / "comparison.json")
    original = baseline["candidate"]
    if (baseline["selection_sha256"] != digest(selected) or baseline["tested_dynamic_sha256"] != commands["binary_sha256"]
            or original["link"]["sha256"] != digest(previous / "rustbox")
            or original["link"]["compiler_control_sha256"] != digest(control)):
        raise ValueError("previous static executable or selected compiler inputs differ")
    _, _, prepare, direct, repeated = prepare_selected_inputs(control, linker_log, selected)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(output)
    with TemporaryDirectory() as temp, TemporaryDirectory(dir=output.parent) as publishing:
        stage = Path(temp)
        product = Path(publishing) / "product"
        objects, changed, metadata = prepare("candidate", stage / "archives")
        archive_hashes = {k: v["pilot"]["candidate_sha256"] for k, v in archives.items()}
        if metadata["archive_sha256"] != original["archive_sha256"] or archive_hashes != original["archive_sha256"]:
            raise ValueError("candidate archives changed between libc trials")

        def arguments(args):
            return staged_arguments(args, BUILD, "candidate", stage / "archives", objects, changed, direct, repeated)

        rc = probe(control, linker_log, providers, product, True, True, kerberos, abi,
                   stage_arguments=arguments, production_coreutils=True, glibc_bundle=bundle)
        report = read(product / (NAME + ".json"))
        if rc:
            log = output.with_name(output.name + ".failed.log")
            copyfile(product / (NAME + ".log"), log)
            raise ValueError(f"static relink failed with status {rc}, see {log}")
        if (report["coreutils_support"] != original["link"]["coreutils_support"]
                or report["kerberos_inputs"] != original["link"]["kerberos_inputs"]
                or report["undefined_symbols"] or report["duplicate_definitions"]):
            raise ValueError("new libc link does not preserve the canonical package inputs")
        elf = product / (NAME + ".elf")
        elf.rename(product / "rustbox")
        write_result(product / "comparison.json", dict(candidate=dict(link=report, archive_sha256=archive_hashes),
                     selection_sha256=digest(selected), tested_dynamic_sha256=commands["binary_sha256"],
                     old_static_sha256=original["link"]["sha256"], glibc_baseline=baseline,
                     baseline_receipt_sha256=digest(previous / "comparison.json")))
        product.rename(output)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for argument in ("control", "linker_log", "group", "previous", "providers", "kerberos", "abi", "bundle", "output"):
        cli.add_argument(argument, type=Path)
    args = cli.parse_args()
    link(**vars(args))
