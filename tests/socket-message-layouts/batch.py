#!/usr/bin/env python3
"""Keep an independently empty compiler projection separate from a failed cold build."""
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"scripts"))
import qualify_socket_message_archives as socket_batch
from verify_unused_type_rebase import digest, write_result


class EmptyProjection(unittest.TestCase):
    def test_empty_then_compiler_failure(self):
        key="work/analysis/inetutils-2.8/libping_audit.a"
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            control=root/"control.json"
            previous=root/"selected.json"
            output=root/"batch"
            write_result(control,dict(source_library_sha256={key:"sha"}))
            write_result(previous,dict(parent_link_sha256=digest(control),archives={}))
            with patch.object(socket_batch,"build",side_effect=socket_batch.NoReduction("empty")):
                result=socket_batch.batch(control,previous,output,[key])
            self.assertEqual(result["unchanged"],{key:None})
            self.assertFalse(result["failures"])
            with patch.object(socket_batch,"build",side_effect=ValueError("source mismatch")):
                result=socket_batch.batch(control,previous,output,[key])
            self.assertEqual(result["failures"],{key:"source mismatch"})
            self.assertFalse(result["unchanged"])
            self.assertFalse(result["verified"])


if __name__=="__main__":
    unittest.main()
