#!/usr/bin/env python3
"""Verify that a static applet run uses the ELF from the matching root and ABI evidence."""
# SPDX-License-Identifier: GPL-3.0-or-later
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_static_public as static
from verify_unused_type_rebase import ROOT, digest, read, write_result


class StaticSuite(TestCase):
    def test_root_identity_and_abi(self):
        gss = ROOT / "evidence/static-gss-client-oracle.json"
        bindings = ROOT / "evidence/multicall-static-symbol-bindings.json"
        root = dict(read(ROOT / "evidence/static-multicall-root-control.json"), static_sha256="elf")
        providers = dict.fromkeys(static.GSS_INPUTS, "archive")
        claim = dict(link=dict(elf_sha256="elf", control_elf_sha256=root["control_sha256"], kerberos_inputs=providers,
                              returncode=0, duplicate_definitions=[], undefined_symbols=[], interpreter=None,
                              direct_needed=[], static_inputs=read(bindings)["prepared_provider_sha256"]),
                     static_gss_client=dict(read(gss), compared_static=True, provider_sha256=providers), isolated_root=root,
                     gss_canonical_oracle_sha256=digest(gss), binding_receipt_sha256=digest(bindings))
        with TemporaryDirectory() as tmp, patch.object(static, "public_binary_suites") as launch:
            out = Path(tmp)
            evidence, elf = out / "claim.json", out / "rustbox"
            write_result(evidence, claim)
            static.verify(evidence, elf, out)
            launch.assert_called_once_with(out, elf, "elf")
            for group, key, value in (("link", "direct_needed", ["libc.so.6"]), ("link", "static_inputs", {}),
                                       ("isolated_root", "static_sha256", "other"), ("isolated_root", "output_sha256", "wrong"),
                                       ("static_gss_client", "compared_static", False), ("static_gss_client", "cases", {}), ("static_gss_client", "provider_sha256", {"libkrb5.a": "other"})):
                altered = deepcopy(claim)
                altered[group][key] = value
                write_result(evidence, altered)
                with self.subTest(group=group, key=key), self.assertRaises(ValueError):
                    static.verify(evidence, elf, out)
            self.assertEqual(launch.call_count, 1)


if __name__ == "__main__":
    main()
