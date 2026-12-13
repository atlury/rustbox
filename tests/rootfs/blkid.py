"""Build disposable regular-file fixtures or check them against util-linux."""
from pathlib import Path
from subprocess import run, PIPE
from tempfile import TemporaryDirectory
import hashlib
import os
import sys

kinds = ['ext2', 'ext3', 'ext4', 'swap']
size = 16 << 20
uuid = '01234567-89ab-cdef-abcd-0123456789ab'
if sys.argv[1] == '--generate':
    fixtures = Path(sys.argv[2]).resolve()
    fixtures.mkdir()
    with TemporaryDirectory() as tmp:
        for kind in kinds:
            name = Path(tmp) / kind
            name.touch(mode=0o600)
            os.truncate(name, size)
            tool = ['mkswap'] if kind == 'swap' else ['mkfs.' + kind, '-q']
            run(tool + ['-L', 'sample label', '-U', uuid, name], check=True)
            with name.open('rb') as f:
                (fixtures / (kind + '.head')).write_bytes(f.read(131072))
    sys.exit()

exe = Path(sys.argv[1]).resolve() / 'blkid'
fixtures = Path(sys.argv[2]).resolve()
reference = '/usr/sbin/blkid'
count = 0
def read(program, args):
    proc = run([program, *args], stdout=PIPE, stderr=PIPE, timeout=5)
    assert proc.returncode >= 0, proc
    return proc.returncode, proc.stdout

def compare(*args):
    global count
    expected = read(reference, ['-c', '/dev/null', *args])
    actual = read(exe, args)
    assert expected == actual, (args, expected, actual)
    count += 1

def snapshot():
    return {p: (p.stat().st_size, hashlib.sha256(p.read_bytes()).digest())
            for p in Path('.').iterdir() if p.is_file()}

with TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for kind in kinds:
        Path(kind).write_bytes((fixtures / (kind + '.head')).read_bytes())
        os.truncate(kind, size)
    Path('zero').write_bytes(bytes(4096))
    Path('short').write_bytes(Path('ext4').read_bytes()[:1024])
    # Synthetic geometry. No allocation or mounting of a multi-terabyte filesystem.
    header = bytearray(Path('ext2').read_bytes()[:131072])
    header[0x460] |= 0x80  # EXT4_FEATURE_INCOMPAT_64BIT
    header[0x550:0x554] = (1).to_bytes(4, 'little')
    Path('large').write_bytes(header)
    os.mkfifo('fifo')
    before = snapshot()
    for kind in kinds:
        for fmt in ['full', 'value', 'device', 'export']:
            compare('-o', fmt, kind)
            compare('-p', '-s', 'UUID', '-s', 'LABEL', '-s', 'TYPE', '-o', fmt, kind)
            if kind != 'swap':
                compare('-p', '-o', fmt, kind)
        compare('-p', '-s', 'USAGE', '-o', 'value', kind)
        compare('-p', '-s', 'NOTHING', kind)
        compare('-s', 'TYPE', '-o', 'value', kind)
        assert read(exe, ['-p', '-o', 'value', '-s', 'UUID', kind]) == (0, (uuid + '\n').encode())
    for name in ['short', 'zero', 'missing']:
        compare('-p', name)
    for fmt in ['full', 'value', 'device', 'export']:
        compare('-o', fmt, *kinds)
    compare('-t', 'TYPE=ext3', '-o', 'device', *kinds)
    compare('-t', 'TYPE=btrfs', *kinds)
    compare('-p', '-o', 'export', 'ext2', 'ext4')
    assert read(exe, ['fifo']) == (2, b'')
    # util-linux 2.39 omits FSLASTBLOCK on swap. Check it from the fixture.
    assert read(exe, ['-p', '-o', 'value', '-s', 'FSLASTBLOCK', 'swap']) == (0, b'4096\n')
    expected = ((1 << 32) << (10 + int.from_bytes(header[0x418:0x41c], 'little'))) + size
    assert read(exe, ['-p', '-o', 'value', '-s', 'FSSIZE', 'large']) == (0, f'{expected}\n'.encode())
    assert snapshot() == before
    print(count, 'util-linux comparisons, UUIDs, swap extent, 64-bit ext size, FIFO refusal and unchanged images passed')
