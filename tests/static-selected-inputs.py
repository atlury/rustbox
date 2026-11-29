#!/usr/bin/env python3
"""Check the shared static/dynamic argument mapping for repeated GNU and util-linux slots."""
# SPDX-License-Identifier: GPL-3.0-or-later
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import link_static_pointer_selection as static
from preview_cargo_multicall import staged_arguments
from verify_unused_type_rebase import digest, read, write_result


class StagedInputs(unittest.TestCase):
    def test_repeated_provider_and_coalesced_coreutils(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            build, stage = root / "build", root / "candidate"
            core, other = Path("lib/.rustbox-libcoreutils.a"), Path("src/util.a")
            for directory in (build, stage):
                for slot in (core, other):
                    path = directory / slot
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(slot.name.encode())
            argv = ["clang", "lib/libcoreutils.a", str(build / other), str(build / other)]
            objs = [stage / other, stage / core]
            options = ({stage / other}, {}, {other: 2})
            expected = ["clang", str(stage / core), str(stage / other), str(stage / other)]
            self.assertEqual(staged_arguments(argv, build, "parent", stage, objs, *options), expected)
            (stage / other).write_bytes(b"reduced")
            self.assertEqual(staged_arguments(argv, build, "candidate", stage, objs, *options), expected)
            with self.assertRaisesRegex(ValueError, "unexpected previous linker input"):
                staged_arguments(argv, build, "parent", stage, objs, *options)
            with self.assertRaisesRegex(ValueError, "unexpected previous linker input"):
                staged_arguments(argv[:-1], build, "candidate", stage, objs, *options)
            (stage / core).write_bytes(b"unexpected")
            with self.assertRaisesRegex(ValueError, "unexpected previous linker input"):
                staged_arguments(argv, build, "candidate", stage, objs, *options)


    def test_rejects_a_different_static_control_before_linking_candidates(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            group = root / "dynamic"
            group.mkdir()
            control, abi, baseline = (root / n for n in ("control", "abi", "baseline"))
            control.write_bytes(b"release")
            abi.write_bytes(b"gss")
            (group / "selection.json").write_bytes(b"selection")
            (group / "verified.json").write_bytes(b"verified")
            support = dict(prepared_provider_sha256={}, kerberos_inputs={}, gss_system_inputs={},
                           linker_command_sha256="command", coreutils_support={"linked_sha256": "production"})
            parent_sha = sha256(b"parent").hexdigest()
            write_result(baseline, dict(link=dict(support, compiler_control_sha256=digest(control),
                         gss_comparisons_sha256=digest(abi), elf_sha256=parent_sha)))
            selected = {"slot": {"pilot": {"control_sha256": "old", "candidate_sha256": "new"}}}

            def prepare(side, stage):
                checksum = "old" if side == "parent" else "new"
                return [], set(), {"archive_sha256": {"slot": checksum}}

            linked = []

            def simulate(control, log, providers, out, *args, stage_arguments, production_coreutils):
                self.assertTrue(production_coreutils)
                self.assertTrue(callable(stage_arguments))
                side = out.parent.name
                linked.append(side)
                out.mkdir(parents=True)
                payload = b"wrong-parent" if wrong else side.encode()
                elf = out / (static.NAME + ".elf")
                elf.write_bytes(payload)
                write_result(out / (static.NAME + ".json"), dict(support, sha256=digest(elf),
                             undefined_symbols=[], duplicate_definitions=[]))
                return 0

            with patch.object(static, "STATIC", baseline), patch.object(static, "probe", simulate), \
                 patch.object(static, "checked_executable", return_value=(selected, {"binary_sha256": "dynamic"})), \
                 patch.object(static, "prepare_selected_inputs", return_value=(b"release", b"selection", prepare, {}, {})):
                output = root / "linked"
                wrong = True
                with self.assertRaisesRegex(ValueError, "static parent"):
                    static.link(control, root, group, root, root, abi, output)
                self.assertEqual(linked, ["parent"])
                self.assertFalse(output.exists())
                rejected, = root.glob("linked-rejected-parent-*/" + static.NAME + ".elf")
                self.assertEqual(rejected.read_bytes(), b"wrong-parent")
                wrong = False
                static.link(control, root, group, root, root, abi, output)
                self.assertEqual(linked, ["parent", "parent", "candidate"])
                self.assertEqual(read(output / "comparison.json")["candidate"]["link"]["sha256"], digest(output / "rustbox"))


if __name__ == "__main__":
    unittest.main()
