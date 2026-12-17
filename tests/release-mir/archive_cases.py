"""Check archive operands, link payloads and module indexes inside offline guests."""
import gzip, lzma, os, shutil, subprocess
from stream_cases import DATA, fixture, guests


def segment(name, data, last):
    # Both segments reuse inode 1. Only the unselected member has data.
    out = bytearray()
    def entry(path, payload, links=2):
        fields = (1,0o100644,0,0,links,0,len(payload),0,0,0,0,len(path)+1,0)
        out.extend(b"070701"+b"".join(b"%08x"%x for x in fields)+path+b"\0")
        out.extend(bytes(-len(out)%4)+payload)
        out.extend(bytes(-len(out)%4))
    pair = [(name,b""),(name+b".other",data)]
    for path,payload in pair if last else reversed(pair):
        entry(path,payload)
    entry(b"TRAILER!!!",b"",1)
    return out+bytes(-len(out)%512)


def prepare(root, arch, stage, packages):
    fixture(packages,root,arch)
    shutil.copy(stage/"rustbox-archive",root/"rb")
    for cmd in "lz4 lz4cat unlz4 gzip tar cpio modinfo depmod modprobe".split():
        (root/"rb"/cmd).symlink_to(os.readlink(stage/cmd))
    def pack(cmd,data):
        return subprocess.check_output([cmd,"-q","-c"],input=data)
    for name,data in (("a",DATA),("b",DATA[::-1])):
        (root/(name+".ref")).write_bytes(data)
        (root/(name+".frame")).write_bytes(pack("lz4",data))
    (root/"both").write_bytes(DATA+DATA[::-1])
    (root/"segments").write_bytes(segment(b"left",DATA,True)+segment(b"right",DATA[::-1],False))
    (root/".tgz").write_bytes(gzip.compress(DATA))
    mods = root/"tree/lib/modules/1.0"
    mods.mkdir(parents=True)
    dep = ""
    for name,ext,encoder in (("base","",bytes),("mid",".gz",gzip.compress),("upper",".xz",lzma.compress),
                             ("leaf",".zst",lambda data: pack("zstd",data))):
        source = (f'const char meta[] __attribute__((section(".modinfo"))) = '
                  f'"name={name}\\0alias=fixture:{name}\\0depends={dep}";')
        obj = subprocess.check_output(["clang","-target",arch+"-linux-musl","-c","-x","c","-","-o","-"],
                                      input=source.encode())
        (mods/(name+".ko"+ext)).write_bytes(encoder(obj))
        dep = name
    (root/"init").write_text("""#!/bin/sh
set -eu
B=/bin/busybox
trap 'echo WAVE_FAIL; exec /bin/busybox sleep 100' EXIT
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
cd /
$B cp a.frame a.lz4
$B cp b.frame b.lz4
/rb/lz4cat a.lz4 b.lz4 >out
$B cmp both out
/rb/lz4 -t a.lz4 b.lz4
/rb/unlz4 -f a.lz4 b.lz4
for f in a b; do
    $B cmp "$f" "$f.ref"
    $B cmp "$f.frame" "$f.lz4"
done
$B cp b .tar
/rb/gzip -df .tgz && exit 1 || test $? = 2
$B cmp b.ref .tar
$B cp .tgz a.gz
$B cp b.ref a
if RUSTBOX_MAX_ITEM_BYTES=65536 /rb/gzip -df a.gz; then exit 1; fi
$B cmp a.gz .tgz
$B cmp b.ref a
test ! -e a.~1~
# Occupied removal slots must survive both exhaustion and a successful retry.
for i in $($B seq 1 256); do echo "$i" >"a.gz.~$i~"; done
if /rb/gzip -df a.gz; then exit 1; fi
$B cmp a.ref a
$B cmp a.gz .tgz
for i in $($B seq 1 256); do test "$($B cat "a.gz.~$i~")" = "$i"; done
$B rm a.gz.~256~
/rb/gzip -df a.gz
test ! -e a.gz
test ! -e a.gz.~256~
test "$($B cat a.gz.~255~)" = 255
echo RETIRE_OK
# A writable, searchable, unreadable directory permits rename, but the
# directory descriptor needed to sync it cannot be opened for reading.
$B mkdir -m 0300 locked
$B cp .tgz durable.gz
if /rb/gzip -df -o locked/result durable.gz; then exit 1; fi
$B cmp .tgz durable.gz
$B cmp a.ref locked/result
$B chmod 0700 locked
/rb/gzip -df -o locked/result durable.gz
test ! -e durable.gz
$B cmp a.ref locked/result
echo SYNC_OK
$B cmp a.ref a
if /rb/gzip -f -o a a; then exit 1; fi
$B cmp a.ref a
$B cp a.frame clash.lz4
$B cp b.frame clash.lz4.lz4
if /rb/unlz4 -f clash.lz4 clash.lz4.lz4; then exit 1; fi
test ! -e clash
$B cmp a.frame clash.lz4
$B cmp b.frame clash.lz4.lz4
echo OPERANDS_OK
$B mkdir dir dst select all
$B cp a dir/file
$B ln dir/file dir/hard
$B ln -s file dir/sym
/rb/tar -cf out.tar dir/
/rb/tar -xOf out.tar dir/file >out
$B cmp a.ref out
for pass in 1 2; do
    /rb/tar -xf out.tar -C dst
    $B cmp a.ref dst/dir/file
    test dst/dir/file -ef dst/dir/hard
    test "$($B readlink dst/dir/sym)" = file
done
echo TAR_OK
cd /select
/rb/cpio -id left right </segments
test ! -e left.other && test ! -e right.other || exit 1
$B cmp /a.ref left
$B cmp /b.ref right
cd /all
/rb/cpio -id </segments
test left -ef left.other
test right -ef right.other
$B cmp /a.ref left
$B cmp /b.ref right
echo SEGMENTS_OK
cd /tree/lib/modules/1.0
for f in *.ko*; do
    test "$(/rb/modinfo -F name ./"$f")" = "${f%%.*}"
done
/rb/depmod -b /tree 1.0
test "$(/rb/modprobe -R -d /tree -S 1.0 fixture:leaf)" = leaf
/rb/modprobe -D -d /tree -S 1.0 leaf >plan
for f in base.ko mid.ko.gz upper.ko.xz leaf.ko.zst; do
    echo insmod /tree/lib/modules/1.0/"$f"
done >expected
$B cmp plan expected
echo INDEX_OK
trap - EXIT
echo WAVE_PASS
exec $B sleep 100
""")


def verify(log):
    lines = log.read_text().splitlines()
    for key in ("SYNC_OK","RETIRE_OK","OPERANDS_OK","TAR_OK","SEGMENTS_OK","INDEX_OK","WAVE_PASS"):
        if lines.count(key)!=1 or "WAVE_FAIL" in lines:
            raise ValueError((log,key))


if __name__=="__main__":
    guests("archive",prepare,verify)
