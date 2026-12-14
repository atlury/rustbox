"""Build an optional ext recovery provider. See RECOVERY.md."""
import argparse
import hashlib
from pathlib import Path
import providers

LOCK = Path(__file__).with_name("recovery.sha256")
FILES = {
    **providers.MUSL,
    "e2fsprogs": {"sbin/e2fsck": "usr/bin/e2fsck", "sbin/mke2fs": "usr/bin/mke2fs",
                  "etc/mke2fs.conf": "etc/mke2fs.conf"},
    "e2fsprogs-extra": {"usr/sbin/resize2fs": "usr/bin/resize2fs", "usr/sbin/tune2fs": "usr/bin/tune2fs"},
    "e2fsprogs-libs": {"usr/lib/libe2p.so.2.*": "usr/lib/libe2p.so.2",
                       "usr/lib/libext2fs.so.2.*": "usr/lib/libext2fs.so.2"},
    "util-linux-misc": {"sbin/fsck": "usr/bin/fsck"},
    **{name: {f"usr/lib/{name}.so.{n}.*": f"usr/lib/{name}.so.{n}"} for name, n in
       [("libblkid", 1), ("libcom_err", 2), ("libeconf", 0), ("libmount", 1), ("libuuid", 1)]},
}
PARTPROBE = {
    "parted": {"usr/sbin/partprobe": "usr/bin/partprobe", "usr/lib/libparted.so.2.*": "usr/lib/libparted.so.2"},
    "device-mapper-libs": {"usr/lib/libdevmapper.so.1.02": "usr/lib/libdevmapper.so.1.02"},
}
LINKS = {**providers.MUSL_LINK,
         **{f"usr/bin/{alias}.ext{n}": target for n in (2, 3, 4)
            for alias, target in [("mkfs", "mke2fs"), ("fsck", "e2fsck")]}}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("arch", choices=providers.MACHINES)
    p.add_argument("cache", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--fetch", action="store_true")
    p.add_argument("--partprobe", action="store_true")
    args = p.parse_args()
    if args.fetch:
        providers.fetch(args.arch, args.cache, LOCK)
    entries = providers.build(args.arch, args.cache, LOCK, FILES | (PARTPROBE if args.partprobe else {}), LINKS)
    providers.pack(entries, args.output)
    size = sum(len(v) for v in entries.values() if isinstance(v, bytes))
    print(args.arch, "bytes", size, "archive", args.output.stat().st_size,
          "SHA256", hashlib.sha256(args.output.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
