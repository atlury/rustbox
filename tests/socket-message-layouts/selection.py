#!/usr/bin/env python3
"""Check source compatibility before replacing translated socket structs."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"scripts"))
from share_socket_message_layouts import HEADER, VECTOR, LENGTHS, SIZE, definitions
from test_socket_message_layouts import INPUT


class SocketLayoutSelection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rows = definitions(INPUT.read_bytes())
        cls.fixture = b"\n".join((SIZE,*LENGTHS,rows[VECTOR][0],rows[HEADER][0]))

    def test_alias_resolution(self):
        self.assertEqual(set(definitions(self.fixture)), {HEADER,VECTOR})
        for invalid in (b"pub type socklen_t = i64;", b"#[cfg(test)]\n"+LENGTHS[0], LENGTHS[0]+b"\npub type socklen_t = u16;"):
            with self.subTest(invalid=invalid):
                self.assertEqual(set(definitions(self.fixture.replace(LENGTHS[0], invalid))), {VECTOR})
        self.assertFalse(definitions(self.fixture.replace(SIZE, b"pub type size_t = u32;")))

    def test_extra_representation(self):
        start = definitions(self.fixture)[HEADER].start()
        data = self.fixture[:start]+b"#[repr(align(16))]\n"+self.fixture[start:]
        self.assertEqual(set(definitions(data)), {VECTOR})


if __name__ == "__main__":
    unittest.main()
