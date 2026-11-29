#!/usr/bin/env python3
"""Check Linux staging integrity and the scope of archive overrides."""
# SPDX-License-Identifier: GPL-3.0-or-later
import hashlib
import io
from pathlib import Path
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import grouped_link_archive_cache as cache
from verify_unused_type_rebase import digest, write_result


def stream(name, payload):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as tar:
        info = tarfile.TarInfo(name)
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    output.seek(0)
    return output


class Cache(unittest.TestCase):
    def test_interrupted_and_wrong_digest(self):
        data = b"staticlib" * 2048
        key = hashlib.sha256(data).hexdigest()
        with TemporaryDirectory() as temp:
            root = Path(temp)
            with self.assertRaises(tarfile.ReadError):
                cache.install(io.BytesIO(stream(key, data).read()[:4000]), root)
            self.assertEqual(list(root.iterdir()), [])
            cache.install(stream(key, data), root)
            self.assertEqual(cache.verified_objects(root, [key]), {key})
            (root / key).chmod(0o644)
            (root / key).write_bytes(b"corrupted")
            self.assertEqual(cache.verified_objects(root, [key]), set())
            cache.install(stream(key, data), root)
            self.assertEqual(cache.verified_objects(root, [key, "0" * 64]), {key})
            with self.assertRaises(ValueError):
                cache.install(stream(key, b"changed"), root)
            self.assertEqual([p.name for p in root.iterdir()], [key])
            self.assertEqual((root / key).read_bytes(), data)
            with self.assertRaises(ValueError):
                cache.install(stream("../outside", data), root)

    def test_warm_mount_keeps_host_control_check(self):
        with TemporaryDirectory() as temp, patch.object(cache, "ROOT", Path(temp)):
            key = "work/analysis/coreutils-9.12/target/libtest.a"
            source = Path(temp) / key
            source.parent.mkdir(parents=True)
            source.write_bytes(b"archive")
            expected = digest(source)
            control = Path(temp) / "control.json"
            write_result(control, dict(source_library_sha256={key:expected}))
            selected = dict(parent_link_sha256=digest(control), archives={key:dict(
                directory="work/analysis/candidates",
                pilot=dict(archive=key, control_sha256=expected, candidate_sha256="2"*64))})
            self.assertEqual(cache.mounts(control, selected, cached=set()), [])
            flags = cache.mounts(control, selected, cached={expected})
            self.assertEqual(flags, ["--mount",
                f"type=volume,src={cache.VOLUME},dst=/work/{key},volume-subpath={expected},volume-nocopy,readonly"])
            source.write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError, "host archive differs"):
                cache.mounts(control, selected, cached={expected})


if __name__ == "__main__":
    unittest.main()
