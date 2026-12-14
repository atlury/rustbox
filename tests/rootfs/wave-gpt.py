"""Cross-check GPT writers on zeroed regular images with Python and util-linux partx."""
from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib


def invoke(*cmd, script="", ok=True):
    p = subprocess.run(cmd, input=script.encode(), capture_output=True, timeout=20)
    assert p.returncode == (0 if ok else 1), (cmd, p.stderr, p.returncode)
    return p.stdout


def check(path, count):
    image = path.read_bytes()
    assert image[450] == 0xee and image[510:512] == b'\x55\xaa'
    last = len(image) // 512 - 1
    assert struct.unpack_from('<II', image, 454) == (1, last)
    entries = image[1024:34 * 512]
    assert entries == image[-33 * 512:-512]
    assert not any(entries[count * 128:]) and not any(image[34 * 512:-33 * 512])
    seen = set()
    for index in range(count):
        row = entries[index * 128:][:128]
        identity = uuid.UUID(bytes_le=row[16:32])
        assert identity.version == 4 and identity not in seen
        seen.add(identity)
        first = 2048 * (index + 1)
        assert struct.unpack_from('<QQ', row, 32) == (first, first + 2047)
    for here, other, array in [(1, last, 2), (last, 1, last - 32)]:
        h = bytearray(image[here * 512:][:92])
        sig, revision, size, checksum, reserved = struct.unpack_from('<8s4I', h)
        assert (sig, revision, size, reserved) == (b'EFI PART', 0x10000, 92, 0)
        h[16:20] = bytes(4)
        assert zlib.crc32(h) == checksum
        assert struct.unpack_from('<4Q', h, 24) == (here, other, 2048, last - 33)
        assert struct.unpack_from('<QIII', h, 72) == (array, 128, 128, zlib.crc32(entries))
    assert image[568:584] == image[-456:-440]
    args = ('-grb', '-o', 'NR,START,END,SECTORS,SIZE', path)
    assert invoke('partx', *args).split() == invoke(root / 'partx', *args).split()


if not __debug__:
    sys.exit("enable assertions")
root = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    path = Path('blank')
    zero = bytes(8 << 20)
    path.write_bytes(zero)
    disk_id = "AA906F07-6D80-47E0-9977-762591255962"
    header = f'label: gpt\nlabel-id: {disk_id}\n'
    row = 'start=2048,size=2048,type=L,name="test β"\n'
    script = header + row + 'start=4096,size=2048,type=S\n'
    for bad in [header, header + row * 2, script.replace("4096", "4095"),
                script.replace('4096', '14304'), script.replace('2048', '0'),
                script.replace('type=S', 'type=bogus'), script.replace('test β', 'x' * 37),
                script.replace('type=S', 'uuid=' + disk_id), script.replace('size=', 'start='),
                script.replace('4096', '18446744073709551615')]:
        invoke(root / 'sfdisk', path, script=bad, ok=False)
        assert path.read_bytes() == zero
    invoke(root / 'sfdisk', '-nq', path, script=script)
    assert path.read_bytes() == zero
    invoke(root / 'sfdisk', '-q', path, script=script)
    check(path, 2)
    data = path.read_bytes()
    assert str(uuid.UUID(bytes_le=data[568:584])).upper() == disk_id
    assert data[1080:1152].decode("utf-16-le").rstrip("\0") == "test β"
    invoke(root / 'sfdisk', path, script=script, ok=False)
    assert path.read_bytes() == data
    path.write_bytes(zero)
    for bad in ['g\nn\n\n2048\n4095\n', 'g\nn\n1\n2048\n4095\nw\nq\n']:
        invoke(root / 'fdisk', path, script=bad, ok=False)
        assert path.read_bytes() == zero
    invoke(root / 'fdisk', path, script='g\nn\n1\n2048\n4095\nw\n')
    check(path, 1)
    print("GPT headers, both CRCs, Unicode names, util-linux partx and unchanged refusals passed")
