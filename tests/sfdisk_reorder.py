# SPDX-License-Identifier: GPL-3.0-or-later
"""Check sfdisk --reorder on regular files against independently constructed disk bytes."""
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

binary = Path(sys.argv[1]).resolve()
sector = 512
sectors = 256
# Two different entries begin at the same sector. Their original slot order matters.
starts = [64, None, 32, 32]

def entry(index, start, stride):
    data = bytearray(stride)
    if stride == 16:
        data[1] = 10 + index
        if start is not None:
            data[4] = 0x83
            struct.pack_into("<II", data, 8, start, 1)
    else:
        data[16] = index + 1
        data[-1] = 128 + index
        if start is not None:
            data[:16] = bytes.fromhex("af3dc60f838472478e793d69d8477de4")
            struct.pack_into("<QQ", data, 32, start, start)
    return bytes(data)

def disk(stride, records):
    image = bytearray(sector * sectors)
    image[440:444] = b"test"
    image[510:512] = b"\x55\xaa"
    if stride == 16:
        image[446:510] = records
        return image
    image[450] = 0xee
    struct.pack_into("<II", image, 454, 1, sectors - 1)
    blocks = (len(records) + sector - 1) // sector
    for here, other, table in [(1, sectors - 1, 2), (sectors - 1, 1, sectors - 1 - blocks)]:
        header = bytearray(92)
        struct.pack_into("<8sIIIIQQQQ16sQIII", header, 0,
                         b"EFI PART", 0x10000, len(header), 0, 0, here, other,
                         2 + blocks, sectors - 2 - blocks, bytes(range(16)), table,
                         len(records) // stride, stride, zlib.crc32(records))
        struct.pack_into("<I", header, 16, zlib.crc32(header))
        image[here * sector:here * sector + len(header)] = header
        image[table * sector:table * sector + len(records)] = records
    return image

with tempfile.TemporaryDirectory() as directory:
    path = Path(directory, "disk.img")
    for stride in (16, 128, 256, 512):
        records = [entry(i, start, stride) for i, start in enumerate(starts)]
        before = disk(stride, b"".join(records))
        after = disk(stride, records[2] + records[3] + records[0] + bytes(stride))
        path.write_bytes(before)
        for opts, expected in [(["--no-act"], before), ([], after), ([], after)]:
            subprocess.run([binary, "sfdisk", *opts, "--reorder", path], check=True)
            assert path.read_bytes() == expected, (stride, opts)
