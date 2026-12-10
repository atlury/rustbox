# SPDX-License-Identifier: GPL-3.0-or-later
"""Check partition scanning, reordering and GPT copy recovery on regular-file images."""
import json
import os
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

binary = Path(sys.argv[1]).resolve()
sector = 512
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

def disk(stride, records, sectors=256):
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

    for count, stride in [(257, 128), (265, 192), (4096, 512)]:
        per_read = 4096 // stride
        occupied = sorted({0, per_read - 1, per_read, 255, 256, count - 1})
        records = bytearray(count * stride)
        for i in occupied:
            records[i * stride:(i + 1) * stride] = entry(0, 5000 + i, stride)
        before = disk(stride, records, sectors=16384)
        path.write_bytes(before)

        limits = dict(os.environ, RUSTBOX_MAX_ENTRIES=str(count),
                      RUSTBOX_MAX_ITEM_BYTES=str(len(records)))
        def query(*args, env=limits):
            return subprocess.run([binary, "sfdisk", *args, path], env=env, capture_output=True)

        full = query("--json")
        assert full.returncode == 0 and not full.stderr, full
        parts = json.loads(full.stdout)["partitiontable"]["partitions"]
        assert [(p["node"], p["start"]) for p in parts] == [
            (str(path) + str(i + 1), 5000 + i) for i in occupied]
        for name, value in [("RUSTBOX_MAX_ENTRIES", count), ("RUSTBOX_MAX_ITEM_BYTES", len(records))]:
            reduced = {**limits, name: str(value - 1)}
            for command in ("--json", "--list", "--reorder"):
                rejected = query(command, env=reduced)
                assert rejected.returncode == 1 and not rejected.stdout and b"limit" in rejected.stderr
                assert path.read_bytes() == before
            for command in ("--show-size", "--show-geometry"):
                normal, limited = query(command), query(command, env=reduced)
                assert (normal.returncode, normal.stderr) == (0, b"") and normal.stdout
                assert (limited.returncode, limited.stdout, limited.stderr) == (0, normal.stdout, b"")

    # Keep both readable signatures while the partition array itself is unavailable.
    path.write_bytes(before[:2 * sector])
    truncated = query("--list")
    assert truncated.returncode == 1 and not truncated.stdout and b"beyond device" in truncated.stderr
    wipe = subprocess.run([binary, "wipefs", "--noheadings", path], capture_output=True, check=True)
    assert b"gpt" in wipe.stdout and b"dos" in wipe.stdout, wipe.stdout
    blkid = subprocess.run([binary, "blkid", "-p", path], capture_output=True, check=True)
    assert b'PTTYPE="gpt"' in blkid.stdout, blkid.stdout

    # Both the occupied slot and the damaged byte lie beyond the first 32 KiB.
    count, stride, sectors = 1025, 128, 4096
    records = bytearray(count * stride)
    records[-stride:] = entry(0, 2048, stride)
    healthy = disk(stride, records, sectors)
    for header_lba in (1, sectors - 1):
        table_lba = struct.unpack_from("<Q", healthy, header_lba * sector + 72)[0]
        damaged = bytearray(healthy)
        damaged[table_lba * sector + len(records) - 1] ^= 1
        path.write_bytes(damaged)
        listing = subprocess.run([binary, "fdisk", "-l", path], check=True, capture_output=True)
        assert (str(path) + str(count)).encode() in listing.stdout
        assert path.read_bytes() == damaged
        subprocess.run([binary, "fdisk", path], input=b"w\n", check=True, capture_output=True)
        assert path.read_bytes() == healthy

    # Queries may use an intact backup. Writes require a valid primary.
    queries = [("--json",), ("--dump",), ("--list",), ("--list-free",),
               ("--disk-id",), ("--part-type", "1"), ("--activate",)]
    for sector, header_size in [(512, 92), (512, 500), (4096, 1536)]:
        healthy = disk(128, entry(0, 100, 128))
        for here in (1, 255):
            pos = here * sector
            struct.pack_into("<II", healthy, pos + 12, header_size, 0)
            struct.pack_into("<I", healthy, pos + 16, zlib.crc32(healthy[pos:pos + header_size]))

        def run(args, env=None):
            opt, *operands = args
            return subprocess.run([binary, "sfdisk", "--sector-size", str(sector), opt, path,
                                   *operands], capture_output=True, env=env, timeout=10)

        path.write_bytes(healthy)
        outputs = [run(args) for args in queries]
        assert all(r.returncode == 0 for r in outputs), outputs
        if header_size > 128:
            limited = run(("--list",), dict(os.environ, RUSTBOX_MAX_ITEM_BYTES="128"))
            assert limited.returncode == 1 and b"limit" in limited.stderr and not limited.stdout
        for damage in (sector, sector + header_size - 1, 2 * sector + 32):
            damaged = bytearray(healthy)
            damaged[damage] ^= 1
            path.write_bytes(damaged)
            for args, good in zip(queries, outputs):
                result = run(args)
                assert (result.returncode, result.stdout, result.stderr) == (0, good.stdout, good.stderr), args
            for args in [("--reorder",), ("--delete", "1"), ("--part-label", "1", "changed"),
                         ("--activate", "1"), ("--verify",), ("--backup-pt-sectors",)]:
                refusal = run(args)
                assert refusal.returncode == 1 and not refusal.stdout and b"primary" in refusal.stderr, args
            assert path.read_bytes() == damaged
            damaged[254 * sector + 32] ^= 1
            path.write_bytes(damaged)
            rejected = run(("--json",))
            assert rejected.returncode == 1 and not rejected.stdout and rejected.stderr

        path.write_bytes(healthy)
        subprocess.run([binary, "sfdisk", "--sector-size", str(sector), "--relocate",
                        "gpt-bak-mini", path], check=True, capture_output=True)
        moved = bytearray(path.read_bytes())
        assert struct.unpack_from("<Q", moved, sector + 32)[0] < 255
        moved[2 * sector + 32] ^= 1
        path.write_bytes(moved)
        recovered = run(("--json",))
        assert (recovered.returncode, recovered.stdout) == (0, outputs[0].stdout), recovered

    sector = 512
    for start in (0, 1, 5):
        empty = bytearray(entry(0, start, 16))
        struct.pack_into("<I", empty, 12, 0)
        path.write_bytes(disk(16, empty + bytes(48)))
        result = subprocess.run([binary, "fdisk", "-l", path], check=True, capture_output=True)
        assert result.stdout.splitlines()[-1].split()[1:4] == [
            str(start).encode(), str(start).encode(), b"0"]
