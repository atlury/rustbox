"""Check primary DOS metadata in disposable images against raw bytes and util-linux."""
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile

tool = Path(sys.argv[1]).resolve() / "sfdisk"
trace = Path(sys.argv[2]).resolve()


def run(program, *args, ok=True):
    p = subprocess.run([program, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    assert p.returncode == int(not ok), (p.args, p.stderr, p.returncode)
    return p.stdout


with tempfile.TemporaryDirectory() as tmp, trace.open("w") as out:
    os.chdir(tmp)
    ref = Path("ref")
    disk = Path("image0")
    data = bytearray(8 << 20)
    data[0:440] = b"x" * 440
    data[440:444] = bytes.fromhex("12345678")
    data[510:512] = b"\x55\xaa"
    for i in range(4):
        start = 2048 + 2048 * i
        off = 446 + i * 16
        data[off+4] = 0x83
        data[off+8:off+12] = start.to_bytes(4, "little")
        data[off+12:off+16] = (2048).to_bytes(4, "little")
        data[start*512] = i + 1
    for image in ref, disk:
        image.write_bytes(data)
    for mask in range(16):
        args = [str(i+1) for i in range(4) if mask & (1 << i)]
        for i in range(4):
            data[446+16*i] = 128 if str(i+1) in args else 0
        run("sfdisk", "--activate", ref, *(args or ["-"]))
        run(tool, "-A", disk, *(args or ["-"]))
        raw = disk.read_bytes()
        assert raw == data == ref.read_bytes(), mask
        print("active", mask, *raw[446:510:16], file=out)
        assert run(tool, "--activate", disk) == run("sfdisk", "--activate", disk)
    for num in (1, 0xabcdef, 0x80000000, 0xffffffff):
        value = f"0x{num:08x}"
        data[440:444] = num.to_bytes(4, "little")
        run("sfdisk", "--disk-id", ref, value)
        run(tool, "--disk-id", disk, value)
        raw = disk.read_bytes()
        assert raw == data == ref.read_bytes(), value
        print("id", num, *raw[440:444], file=out)
        assert run(tool, "--disk-id", disk) == run("sfdisk", "--disk-id", disk)
    for action, wrong in [("--activate", ["0", "5", "11", "1 -", "2 0"]),
                          ("--disk-id", ["0x00", "1", "0x+1234567", "0x111111111", "0x00000001 extra"])]:
        for arg in wrong:
            run(tool, action, disk, *arg.split(), ok=False)
            assert disk.read_bytes() == data
        args = ["1"] if action == "--activate" else ["0x12345678"]
        with disk.open("rb") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            run(tool, action, disk, *args, ok=False)
        for link in os.link, os.symlink:
            link(disk, "alias")
            run(tool, action, "alias", *args, ok=False)
            os.unlink("alias")
        assert disk.read_bytes() == data
        for off, new in [(450, 0x42), (450, 0xEE), (450, 5), (510, 0), (446, 1)]:
            bad = data.copy()
            bad[off] = new
            disk.write_bytes(bad)
            run(tool, action, disk, *args, ok=False)
            assert disk.read_bytes() == bad
        disk.write_bytes(data)
    print("16 active sets, 4 disk IDs, 20 read comparisons and 26 unchanged refusals passed")
