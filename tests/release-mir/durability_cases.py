"""Check ext4 recovery at flushes, reordered writes and partial requests."""
import argparse
import gzip
from importlib import import_module
import os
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
if $B grep -qw recovered /proc/cmdline; then
    # Offline repair only inside the disposable two-group test guest.
    test "$$" = 1
    $B mount -t sysfs sys /sys
    test "$($B cat /sys/block/vda/size)" = 65536
    : > /etc/fstab
    $B ln -s /proc/mounts /etc/mtab
    # A second damaged superblock on another copy must prevent recovery.
    $B dd if=/dev/vda of=/bad bs=4096 2>/dev/null
    $B dd if=/dev/zero of=/bad bs=4096 seek=4096 count=1 conv=notrunc 2>/dev/null
    status=0
    /usr/bin/e2fsck -fn -b 4096 -B 4096 /bad >/err 2>&1 || status=$?
    test "$status" = 8
    $B grep -q "Bad magic number" /err
    echo BAD_BACKUP_REJECTED
    status=0
    /usr/bin/e2fsck -pf -b 4096 -B 4096 /dev/vda || status=$?
    test "$status" -le 1
    /usr/bin/e2fsck -fn /dev/vda
    $B sync
    $B mount -t ext4 -o ro,noload /dev/vda /tmp
    for f in item item.gz; do
        if test -e "/expected/$f"; then
            $B cmp "/expected/$f" "/tmp/$f"
        else
            test ! -e "/tmp/$f"
        fi
    done
    $B umount /tmp
    echo ALTERNATE_OK "$status"
    trap - EXIT
    echo WAVE_PASS
    exec $B sleep 100
fi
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
    # Leave zero regions sparse across thousands of recovery trials.
    with scratch.open("wb") as f:
        f.truncate(len(image))
        zero = bytes(65536)
        view = memoryview(image)
        for pos in range(0,len(image),len(zero)):
            if image[pos:pos+len(zero)] != zero:
                f.seek(pos)
                f.write(view[pos:pos+len(zero)])
    subprocess.run(["e2fsck", "-p", "-E", "journal_only", scratch], check=True,
                   capture_output=True, env=dict(os.environ, LC_ALL="C"))
    return inspect(work, scratch, source, target, decode)


def inspect(work, scratch, source, target, decode):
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


def verify(work, source, target, decode, report, stride, repair=None):
    # QEMU block/blklogwrites.c version 1, plain writes and flushes only.
    disk = bytearray((work / "start").read_bytes())
    log = (work / "writes.bin").read_bytes()
    magic, version, count, sector = struct.unpack_from("<QQQI", log)
    if (magic, version, sector) != (0x6a736677736872, 1, 512):
        raise ValueError("unknown log format")
    states = [recovered(work, disk, source, target, decode)]
    offset, flushes = sector, 0
    pending = []
    cuts = reordered = failures = 0
    repairs = []
    with report.open("w") as out, report.with_suffix(".cuts").open("w") as trials:
        print("last_entry\tsectors\tmask\trecovered", file=trials)
        print("entry\tsector\tlength\tflush\trecovered", file=out)
        print("initial", "-", "-", "-", states[0], sep="\t", file=out)
        for i in range(count):
            block, length, flag, extra = struct.unpack_from("<QQQQ", log, offset)
            offset += sector
            start, size = block * sector, length * sector
            if extra or flag != int(length == 0) or offset + size > len(log) or start + size > len(disk):
                raise ValueError(("unsupported write", i))
            flushes += flag
            if not flag:
                end = start+size
                if any(start < hi and lo < end for lo,hi,_ in pending):
                    raise ValueError(("overlapping requests before flush",i))
                pending.append((start,end,disk[start:end]))
                if block % stride or length % stride:
                    raise ValueError(("unaligned request",i))
                # Persist consecutive complete units of this request alone.
                unit = sector*stride
                for pos in range(0,size,unit):
                    disk[start+pos:start+pos+unit] = log[offset+pos:offset+pos+unit]
                    if pos+unit < size:
                        try:
                            state = recovered(work,disk,source,target,decode)
                        except subprocess.CalledProcessError as err:
                            if err.cmd[0] != "e2fsck":
                                raise
                            print(report.stem, i, (pos+unit)//sector, err.stderr.splitlines()[:1])
                            if repair and start+pos+unit == 1536 and err.returncode == 8 and (
                                    b"Superblock checksum does not match" in err.stderr):
                                state = repair(disk, i, states[-1])
                                repairs.append(state)
                                state = "alternate-" + state
                            else:
                                failures += 1
                                state = f"e2fsck exit {err.returncode}"
                        print(i,(pos+unit)//sector,"-",state,sep="\t",file=trials)
                        cuts += 1
                offset += size
            # Disjoint writes commute. Every crash between flushes corresponds
            # to a subset. The ordinary prefix checks cover all low-bit masks.
            if flag or i+1 == count:
                for mask in range(1,1 << len(pending)):
                    if mask & (mask+1) == 0:
                        continue
                    trial = disk.copy()
                    for bit,(lo,hi,old) in enumerate(pending):
                        if not mask & (1 << bit):
                            trial[lo:hi] = old
                    state = recovered(work,trial,source,target,decode)
                    print(i-int(flag),"-",mask,state,sep="\t",file=trials)
                    reordered += 1
                pending.clear()
            states.append(recovered(work, disk, source, target, decode))
            print(i, block, length, flag, states[-1], sep="\t", file=out)
    if offset != len(log) or disk != (work / "disk.raw").read_bytes() or not flushes:
        raise ValueError("incomplete block log")
    transitions = [s for i, s in enumerate(states) if not i or s != states[i - 1]]
    if transitions != ["original", "both", "published"]:
        raise ValueError(states)
    if repair and not {"original", "both"}.issubset(repairs):
        raise ValueError(("missing recovery before or after publication", repairs))
    print(report.stem, len(states), "prefixes,", flushes, "flushes,", cuts, "cuts,", reordered,
          "reordered,", failures, "unrecovered cuts,", len(repairs), "repairs", flush=True)
    return failures


def test(work, arch, mode, decode, stage, packages, logs, stride, cache=None):
    source, target = ("item.gz", "item") if decode else ("item", "item.gz")
    base = work / "base"
    base.mkdir()
    (base / source).write_bytes(gzip.compress(DATA, mtime=0) if decode else DATA)
    (base / target).write_bytes(OLD)
    geometry = ["-g", "4096"] if cache else []
    subprocess.run(["mke2fs", *geometry, "-q", "-t", "ext4", "-b", "4096", "-E",
                    "lazy_itable_init=0,lazy_journal_init=0", "-d", base, "-F", work / "start", "32M"], check=True)
    shutil.copyfile(work / "start", work / "disk.raw")
    (work / "writes.bin").touch()
    op = "decode" if decode else "encode"
    log = logs / f"{arch}-{mode}-{op}.log"
    boot(work, arch, stage / arch / mode / "usr/bin", packages / ("virt-" + arch),
         log, prepare, op, lan=False, record_disk=True)

    def repair(image, entry, state):
        import providers
        r = import_module("recovery-provider")
        overlay = providers.build(arch, cache, r.LOCK, r.FILES, r.LINKS)
        path = log.with_suffix(f".{entry}.boot")
        path.with_suffix(".raw.gz").write_bytes(gzip.compress(image, compresslevel=1))

        def check(root, *args):
            prepare(root, *args)
            providers.install(overlay, root)
            expected = root / "expected"
            expected.mkdir()
            if state != "published":
                shutil.copy(base / source, expected / source)
            shutil.copy(base / target if state == "original" else work / "published", expected / target)

        with tempfile.TemporaryDirectory(dir=work) as tmp:
            guest = Path(tmp)
            disk = guest / "disk.raw"
            disk.write_bytes(image)
            (guest / "writes.bin").touch()
            boot(guest, arch, stage / arch / mode / "usr/bin", packages / ("virt-" + arch),
                 path, check, "recovered", lan=False, record_disk=True)
            serial = path.read_bytes()
            if serial.count(b"ALTERNATE_OK") != 1 or serial.count(b"BAD_BACKUP_REJECTED") != 1:
                raise ValueError("missing guest recovery")
            subprocess.run(["e2fsck", "-fn", disk], check=True, capture_output=True)
            observed = inspect(work, disk, source, target, decode)
            if observed != state:
                raise ValueError(("unexpected rollback", entry, state, observed))
            return observed

    return verify(work, source, target, decode, log.with_suffix(".tsv"), stride, repair if cache else None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stage", "packages", "logs"):
        parser.add_argument(name, type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--sector-cuts", action="store_true")
    group.add_argument("--backup-recovery", type=Path, metavar="CACHE",
                       help="test the pinned recovery provider with two block groups and 512-byte cuts")
    args = parser.parse_args()
    cache = args.backup_recovery
    stride = 1 if args.sector_cuts or cache else 8
    stage, packages, logs = args.stage.resolve(), args.packages.resolve(), args.logs.resolve()
    failures = 0
    logs.mkdir(parents=True, exist_ok=True)
    for arch in ("aarch64", "x86_64"):
        for mode in ("full", "compact"):
            for decode in (True, False):
                with tempfile.TemporaryDirectory(dir=logs) as tmp:
                    failures += test(Path(tmp), arch, mode, decode, stage, packages, logs, stride, cache)
    if failures:
        sys.exit(f"{failures} partial writes failed journal recovery")
