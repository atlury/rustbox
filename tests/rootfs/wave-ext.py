"""Linux e2fsprogs interoperability, temporary regular files only."""
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile


def run(*args, ok=True):
    p = sp.run(args, capture_output=True, timeout=30)
    if (p.returncode == 0) != ok:
        raise SystemExit((args, p.returncode, p.stdout, p.stderr))
    return p.stdout


if not __debug__:
    sys.exit("enable assertions")
cmd = Path(sys.argv[1]).resolve() / 'e2label'
with tempfile.TemporaryDirectory(dir='.') as tmp:
    os.chdir(tmp)
    image = Path('fs')
    for kind in ('ext2', 'ext3', 'ext4'):
        for bs in (1024, 4096):
            with image.open('wb') as f:
                f.truncate(32 << 20)
            features = ['-O', 'orphan_file'] if kind == 'ext4' and bs == 1024 else []
            run('mkfs.' + kind, '-qF', '-b', str(bs), '-L', 'first', *features, image)
            before = image.read_bytes()
            with image.open('rb'):
                run(cmd, image, 'busy', ok=False)
            assert image.read_bytes() == before
            for label in ('0123456789ABCDEF', 'new', ''):
                run(cmd, image, label)
                assert run('e2label', image) == run(cmd, image) == label.encode() + b'\n'
                run('e2fsck', '-fn', image)
                after = bytearray(image.read_bytes())
                for offset in ([1024, 8193 * bs, 24577 * bs] if bs == 1024 else [1024]):
                    start = offset + 120
                    assert after[start:start+16] == label.encode().ljust(16,b'\0')
                    after[start:start+16] = before[start:start+16]
                    if kind == 'ext4':
                        c = offset + 1020
                        after[c:c+4] = before[c:c+4]
                assert after == before
            if bs == 1024:
                with image.open('r+b') as f:
                    f.seek(24577 * bs + 56)
                    f.write(b'\0')
                broken = image.read_bytes()
                run(cmd, image, 'new', ok=False)
                assert image.read_bytes() == broken
            elif kind == 'ext3':
                # No checksum and no backup in this geometry. Only the
                # recovery flags should prevent the requested label change.
                for field, mask in [(96, 4), (100, 0x10000)]:
                    dirty = bytearray(before)
                    off = 1024 + field
                    flags = int.from_bytes(dirty[off:off+4], 'little')
                    dirty[off:off+4] = (flags | mask).to_bytes(4, 'little')
                    image.write_bytes(dirty)
                    run(cmd, image, 'new', ok=False)
                    assert image.read_bytes() == dirty
            image.unlink()
            print(kind, bs, "passed", flush=True)
