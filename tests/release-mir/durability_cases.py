"""Replay every prefix of an isolated QEMU ext4 write log and check recovered bytes."""
import gzip
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from stream_cases import boot, fixture

DATA = bytes(range(251)) * 149
OLD = b"original\n"


def prepare(root, arch, stage, packages):
    modules = ("virtio_blk", "crc16", "mbcache", "jbd2", "ext4")
    fixture(packages, root, arch, modules + (("virtio_mmio",) if arch == "aarch64" else ()))
    shutil.copy(stage / "gzip", root / "gzip")
    (root / "init").write_text("""#!/bin/sh
set -eu
B=/bin/busybox
trap 'echo WAVE_FAIL; exec /bin/busybox sleep 100' EXIT
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
for m in crc32c_generic libcrc32c virtio_mmio virtio_blk crc16 mbcache jbd2 ext4; do
    if test -e /$m.ko; then $B insmod /$m.ko; fi
done
$B mount -t ext4 -o commit=60 /dev/vda /tmp
cd /tmp
if $B grep -qw decode /proc/cmdline; then
    /gzip -df item.gz
    test ! -e item.gz
else
    /gzip -f item
    test ! -e item
fi
# Include the final deletion in the log even if it would be deferred.
$B sync
trap - EXIT
echo WAVE_PASS
exec $B sleep 100
""")


def recovered(work, image, source, target, decode):
    # Replay the journal on a separate copy. Never repair the log's running image.
    scratch = work / "scratch"
    scratch.write_bytes(image)
    subprocess.run(["e2fsck", "-p", "-E", "journal_only", scratch], check=True, capture_output=True)

    def debug(cmd):
        return subprocess.check_output(["debugfs", "-R", cmd, scratch], stderr=subprocess.PIPE, cwd=work)

    entries = {line.split("/")[5] for line in debug("ls -p /").decode().splitlines() if line.startswith("/")}

    def read(name):
        out = work / "bytes"
        out.unlink(missing_ok=True)
        debug(f"dump /{name} bytes")
        return out.read_bytes()

    if target not in entries:
        raise ValueError("lost destination")
    result = read(target)
    new = result != OLD
    if new and (result if decode else gzip.decompress(result)) != DATA:
        raise ValueError("partial publication")
    if new:
        published = work / "published"
        if not published.exists():
            published.write_bytes(result)
        elif result != published.read_bytes():
            raise ValueError("inconsistent publication")
    if source in entries:
        if read(source) != (work / "base" / source).read_bytes():
            raise ValueError("modified input")
        return "both" if new else "original"
    if not new:
        raise ValueError("lost last copy")
    return "published"


def verify(work, source, target, decode, report):
    # QEMU block/blklogwrites.c version 1, plain writes and flushes only.
    disk = bytearray((work / "start").read_bytes())
    log = (work / "writes.bin").read_bytes()
    magic, version, count, sector = struct.unpack_from("<QQQI", log)
    if (magic, version, sector) != (0x6a736677736872, 1, 512):
        raise ValueError("unknown log format")
    states = [recovered(work, disk, source, target, decode)]
    offset, flushes = sector, 0
    with report.open("w") as out:
        print("entry\tsector\tlength\tflush\trecovered", file=out)
        print("initial", "-", "-", "-", states[0], sep="\t", file=out)
        for i in range(count):
            block, length, flag, extra = struct.unpack_from("<QQQQ", log, offset)
            offset += sector
            start, size = block * sector, length * sector
            if extra or flag != int(length == 0) or offset + size > len(log) or start + size > len(disk):
                raise ValueError(("unsupported write", i))
            flushes += flag
            disk[start:start+size] = log[offset:offset+size]
            offset += size
            states.append(recovered(work, disk, source, target, decode))
            print(i, block, length, flag, states[-1], sep="\t", file=out)
    if offset != len(log) or disk != (work / "disk.raw").read_bytes() or not flushes:
        raise ValueError("incomplete block log")
    transitions = [s for i, s in enumerate(states) if not i or s != states[i - 1]]
    if transitions != ["original", "both", "published"]:
        raise ValueError(states)
    print(report.stem, len(states), "prefixes,", flushes, "flushes", flush=True)


def test(work, arch, mode, decode, stage, packages, logs):
    source, target = ("item.gz", "item") if decode else ("item", "item.gz")
    base = work / "base"
    base.mkdir()
    (base / source).write_bytes(gzip.compress(DATA, mtime=0) if decode else DATA)
    (base / target).write_bytes(OLD)
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-b", "4096", "-E",
                    "lazy_itable_init=0,lazy_journal_init=0", "-d", base, "-F", work / "start", "32M"], check=True)
    shutil.copyfile(work / "start", work / "disk.raw")
    (work / "writes.bin").touch()
    op = "decode" if decode else "encode"
    log = logs / f"{arch}-{mode}-{op}.log"
    boot(work, arch, stage / arch / mode / "usr/bin", packages / ("virt-" + arch),
         log, prepare, op, lan=False, record_disk=True)
    verify(work, source, target, decode, log.with_suffix(".tsv"))


if __name__ == "__main__":
    stage, packages, logs = (Path(x).resolve() for x in sys.argv[1:])
    logs.mkdir(parents=True, exist_ok=True)
    for arch in ("aarch64", "x86_64"):
        for mode in ("full", "compact"):
            for decode in (True, False):
                with tempfile.TemporaryDirectory(dir=logs) as tmp:
                    test(Path(tmp), arch, mode, decode, stage, packages, logs)
