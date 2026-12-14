"""Offline tests for the shared Alpine overlay builder, using only generated fixtures."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import tarfile
import tempfile
import unittest

import providers


class Overlay(unittest.TestCase):
    def test_pin_staging_and_archive(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            package = root / "x86_64/test-provider-1.0-r1.apk"
            package.parent.mkdir()
            with tarfile.open(package, "w:gz") as t:
                for path, value in [(".post-install", b"skip"), ("etc/test", b"data"),
                                    ("bin/arm", b"\x7fELF\x02\x01" + bytes(12) + b"\xb7" + bytes(45))]:
                    item = tarfile.TarInfo(path)
                    item.size = len(value)
                    t.addfile(item, BytesIO(value))
            lock = root / "pins"
            lock.write_text(f"{sha256(package.read_bytes()).hexdigest()}  x86_64/{package.name}\n")

            def build(src):
                return providers.build("x86_64", root, lock, {"test-provider": {src: "etc/test"}},
                                       {"etc/link": "test"})

            entries = build("etc/t*")
            self.assertEqual(entries, {"etc/test": b"data", "etc/link": "test"})
            for src in (".post-install", "bin/arm", "*"):
                with self.assertRaises(ValueError):
                    build(src)
            providers.pack(entries, root / "a")
            providers.pack(dict(reversed(list(entries.items()))), root / "b")
            self.assertEqual((root / "a").read_bytes(), (root / "b").read_bytes())
            stage = root / "stage"
            providers.install(entries, stage)
            providers.install(entries, stage)
            for bad in ({"../escape": b"x"}, {"etc/bad": "../../escape"},
                        {"new": b"y", "etc/test": b"z"}, {"etc/link/new": b"x"}):
                with self.assertRaises(ValueError):
                    providers.install(bad, stage)
            self.assertFalse((stage / "new").exists())
            self.assertEqual((stage / "etc/link").read_bytes(), b"data")
            package.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                build("etc/test")


if __name__ == "__main__":
    unittest.main()
