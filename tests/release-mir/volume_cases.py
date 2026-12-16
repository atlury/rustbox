"""Private image bytes and mounted state inside disposable Linux guests."""
import struct, uuid, zlib
from offline_guest import run


def prepare(root, gnu):
    # UEFI 2.10 §5.3. Check every byte, including unused sectors.
    last = 8191
    disk = uuid.UUID("aa906f07-6d80-47e0-9977-762591255962")
    part = uuid.UUID("f02c7287-8cff-41c2-a298-89085a81cf41")
    linux = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4")
    spec = (f"label: gpt\nlabel-id: {disk}\n"
            f'start=2048,size=2048,type=L,uuid={part},name="test β"\n')
    (root/"spec").write_text(spec)
    (root/"overlap").write_text(spec+"start=4095,size=2,type=S\n")
    (root/"duplicate").write_text(spec+f"start=4096,size=2,uuid={part}\n")
    image = bytearray((last+1)*512)
    head, sector = divmod(last, 63)
    struct.pack_into("<8BII", image, 446, 0, 0, 2, 0, 238, head, sector+1, 0, 1, last)
    image[510:512] = b"\x55\xaa"
    table = bytearray(128*128)
    struct.pack_into("<16s16sQQQ72s", table, 0, linux.bytes_le, part.bytes_le, 2048,
                     4095, 0, "test β".encode("utf-16-le"))
    for here, other, entries in [(1, last, 2), (last, 1, last-32)]:
        h = bytearray(struct.pack("<8s4I4Q16sQ3I", b"EFI PART", 65536, 92, 0, 0, here, other,
                                  2048, last-33, disk.bytes_le, entries, 128, 128, zlib.crc32(table)))
        struct.pack_into("<I", h, 16, zlib.crc32(h))
        image[here*512:here*512+92] = h
        image[entries*512:entries*512+len(table)] = table
    (root/"expected").write_bytes(image)
    empty = bytearray(len(image))
    empty[510:512] = empty[2048*512+510:2048*512+512] = b"\x55\xaa"
    empty[450] = 5
    struct.pack_into("<II", empty, 454, 2048, 4096)
    (root/"empty").write_bytes(empty)
    for flag, generate in (("m", uuid.uuid3), ("s", uuid.uuid5)):
        (root/flag).write_text(str(generate(uuid.NAMESPACE_DNS, "example.org"))+"\n")
    return r"""
i=refusal
i=extended
sfdisk -d empty >got
/bin/busybox grep -Eq 'type= *5' got
[ "$(blkid -p -o value -s PTTYPE empty)" = dos ]
i=uuid
for f in m s; do
    uuidgen -"$f" -n @dns -N example.org >got
    /bin/busybox cmp got "$f"
done
[ "$(uuidparse -rn -o TYPE "$(/bin/busybox cat s)")" = sha1-based ]
/bin/busybox truncate -s 4194304 zero
/bin/busybox cp zero image
for f in overlap duplicate; do
    if sfdisk -q image <"$f"; then exit 1; fi
    /bin/busybox cmp zero image
done
sfdisk -nq image <spec
/bin/busybox cmp zero image
i=gpt
sfdisk -q image <spec
/bin/busybox cmp image expected
[ "$(blkid -p -s PTTYPE -o value image)" = gpt ]
[ "$(fdisk -s image)" = 4096 ]
partx -grb -o NR,START,END,SECTORS,SIZE image >got
[ "$(/bin/busybox xargs /bin/busybox echo <got)" = "1 2048 4095 2048 1048576" ]
if sfdisk -q image <spec; then exit 1; fi
/bin/busybox cmp image expected
i=dos
/bin/busybox cp zero dos
printf 'label: dos\nlabel-id: 0x12345678\nunit: sectors\nsector-size: 512\nstart=2048,size=2048,type=83,bootable\n' | sfdisk -q dos
[ "$(sfdisk --part-type dos 1)" = 83 ]
/bin/busybox cp dos old
sfdisk --part-type dos 1 82
printf '\202' | /bin/busybox dd of=old bs=1 seek=450 conv=notrunc
/bin/busybox cmp dos old
i=stat
[ "$(/rb/stat -c %s image)" = 4194304 ]
/bin/busybox ln -s image alias
[ "$(realpath alias)" = /image ]
if realpath -e alias/; then exit 1; fi
i=mount
/bin/busybox mkdir -p /mnt/case
mount -t tmpfs tmpfs /mnt/case
mountpoint -q /mnt/case
[ "$(findmnt -n -o FSTYPE /mnt/case)" = tmpfs ]
umount /mnt/case
if mountpoint -q /mnt/case; then exit 1; fi
i=shuf
shuf -i 1-9 | /bin/busybox sort >got
/bin/busybox seq 1 9 >wanted
/bin/busybox cmp got wanted
"""


run("volumes", "fdisk sfdisk blkid partx stat realpath mount mountpoint findmnt umount shuf uuidgen uuidparse", prepare)
