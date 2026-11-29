#!/usr/bin/env python3
"""Reject ambiguous slots and altered C exports at the grouped batch linker boundary."""
# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import grouped_small_batches as groups


class LinkInput(unittest.TestCase):
    def test_direct_and_namespaced_slots_require_the_original_c_interface(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = "work/analysis/coreutils-9.12/test/libcoreutils_small_02_normalized_reachable.a"
            source = root / key
            source.parent.mkdir(parents=True)
            source.write_bytes(b"original")
            folder = root / "candidate"
            folder.mkdir()
            other = folder / source.name
            other.write_bytes(b"candidate")
            (root/"batches").mkdir()
            (root/"batches/coreutils-small-02.json").touch()
            row = dict(control_sha256=groups.digest(source), candidate_sha256=groups.digest(other))
            release = dict(source_library_sha256={key:row["control_sha256"]}, namespaced_symbols={})
            with patch.object(groups, "ROOT", root), patch.object(groups, "batch_c_symbols", return_value={"helper"}) as symbols:
                prepare, direct = groups.link_input(key,row,folder,release,[str(source)])
                self.assertEqual(direct,Path(key))
                paths, changed, meta = prepare("candidate", root/"link")
                self.assertEqual(changed,set(paths))
                self.assertEqual(meta["archive_sha256"],row["candidate_sha256"])
                self.assertEqual(paths[0].read_bytes(), b"candidate")
                with self.assertRaisesRegex(ValueError,"direct linker slot"):
                    groups.link_input(key,row,folder,release,[str(source)]*2)
                release["namespaced_symbols"][source.name] = ["helper"]
                slot = str(groups.BUILD/"src"/(".rustbox-namespaced-02-"+source.name))
                namespaced, direct = groups.link_input(key,row,folder,release,[slot])
                self.assertIsNone(direct)
                other.write_bytes(b"corrupt after initial validation")
                for stage, fn in (("direct-changed", prepare), ("namespace-changed", namespaced)):
                    with self.assertRaisesRegex(ValueError,"staged compiler archive differs"):
                        fn("candidate", root / stage)
                other.write_bytes(b"candidate")
                with self.assertRaisesRegex(ValueError,"ambiguous namespaced"):
                    groups.link_input(key,row,folder,release,[slot,str(source)])
                symbols.side_effect = [{"helper"},{"other"}]
                with self.assertRaisesRegex(ValueError,"C symbols changed"):
                    groups.link_input(key,row,folder,release,[slot])


if __name__ == "__main__":
    unittest.main()
