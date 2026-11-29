#!/usr/bin/env python3
"""Run the public dispatch and command suites against a static multicall with verified ABI and root checks."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from pathlib import Path

from qualify_ffi_cohort import public_binary_suites
from verify_unused_type_rebase import ROOT, digest, read


GSS_INPUTS = {f"lib{name}.a" for name in ("gssapi_krb5", "krb5", "k5crypto", "krb5support", "keyutils")}


def verify(evidence, elf, output):
    proven = read(evidence)
    link, root, gss = proven["link"], proven["isolated_root"], proven["static_gss_client"]
    oracle = ROOT / "evidence/static-gss-client-oracle.json"
    bindings = ROOT / "evidence/multicall-static-symbol-bindings.json"
    canonical = read(oracle)
    baseline = read(ROOT / "evidence/static-multicall-root-control.json")
    if (link["returncode"] != 0 or link["duplicate_definitions"] or link["undefined_symbols"] or link["interpreter"]
            or link["direct_needed"] or root["static_sha256"] != link["elf_sha256"]
            or root["control_sha256"] != link["control_elf_sha256"]
            or any(root[k] != baseline[k] for k in ("control_sha256", "output_sha256", "comparisons", "applets"))
            or not gss["compared_static"] or set(link["kerberos_inputs"]) != GSS_INPUTS
            or gss["provider_sha256"] != link["kerberos_inputs"]
            or proven["gss_canonical_oracle_sha256"] != digest(oracle)
            or proven["binding_receipt_sha256"] != digest(bindings) or link["static_inputs"] != read(bindings)["prepared_provider_sha256"]
            or any(gss[key] != canonical[key] for key in ("cases", "shared_sha256", "c_source_sha256", "output_sha256"))):
        raise ValueError("expected a static link with the matching canonical client and root comparisons")
    output.mkdir(parents=True, exist_ok=True)
    public_binary_suites(output, elf, link["elf_sha256"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for n in ("evidence", "elf", "output"):
        cli.add_argument(n, type=Path)
    args = cli.parse_args()
    verify(args.evidence, args.elf, args.output)
