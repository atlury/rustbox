"""ZIP64 and publication boundary cases for the installed archive binary."""
import io, os, shutil, struct, zipfile
from stream_cases import DATA, fixture, guests


def prepare(root, arch, stage, packages):
    fixture(packages, root, arch)
    shutil.copy(stage/"rustbox-archive",root/"rb")
    for app in ("zip","unzip","zipinfo"):
        (root/"rb"/app).symlink_to(os.readlink(stage/app))
    for index,content in enumerate((DATA,DATA[::-1])):
        (root/f"source{index}").write_bytes(content)
        with zipfile.ZipFile(root/f"writer{index}.zip","w",zipfile.ZIP_DEFLATED) as z:
            z.writestr("shared",content)
    (root/"old").write_bytes(b"previous")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf,"w",zipfile.ZIP_DEFLATED) as z:
        z.writestr("payload",DATA)
    raw = buf.getvalue()
    body,end = raw[:-22],raw[-22:]
    size,off = struct.unpack_from("<II",end,12)
    (root/"plain.zip").write_bytes(raw)
    with zipfile.ZipFile(root/"holes.zip","w") as z:
        for name,data in (("zero",bytes(65536)),("middle",bytes(32768)+DATA),
                          ("end",DATA+bytes(65537)),("empty",b"")):
            (root/("ref-"+name)).write_bytes(data)
            z.writestr(name,data)

    def archive(n,offset):
        record = struct.pack("<4sQHHIIQQQQ",b"PK\x06\x06",n,45,45,0,0,1,1,size,off)
        locator = struct.pack("<4sIQI",b"PK\x06\x07",0,offset,1)
        return body+record+locator+end

    wide = archive(44,len(body))
    with zipfile.ZipFile(io.BytesIO(wide)) as z:
        if z.read("payload") != DATA:
            raise ValueError("invalid reference fixture")
    (root/"wide.zip").write_bytes(wide)
    for label,n,pos in (("short",43,len(body)),("long",45,len(body)),
                        ("maxsize",2**64-1,len(body)),("maxoffset",44,2**64-1)):
        (root/label).write_bytes(archive(n,pos))
    crc = bytearray(raw)
    crc[14] ^= 1
    crc[off+16] ^= 1
    (root/"crc").write_bytes(crc)
    for i in range(1,257):
        (root/f"payload.~{i}~").write_bytes(b"previous")
    (root/"init").write_text("""#!/bin/sh
set -eu
B=/bin/busybox
trap 'echo WAVE_FAIL; exec /bin/busybox sleep 100' EXIT
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
cd /
reject() {
    if "$@"; then echo unexpected success "$@"; exit 1; else rc=$?; fi
    [ "$rc" -lt 128 ]
}
for f in plain.zip wide.zip; do
    /rb/unzip -t "$f"
    /rb/unzip -p "$f" payload >out
    $B cmp out source0
    /rb/zipinfo -1 "$f" >out
    echo payload >list
    $B cmp out list
done
/rb/unzip holes.zip
for f in zero middle end empty; do $B cmp "$f" "ref-$f"; done
$B cp old payload
reject /rb/unzip -o wide.zip
$B cmp payload old
for f in payload.~*; do $B cmp old "$f"; done
$B rm payload.~256~
/rb/unzip -o wide.zip
$B cmp payload source0
$B cmp old payload.~255~
$B cp old payload
reject /rb/unzip plain.zip
$B cmp payload old
for f in short long maxsize maxoffset crc; do
    reject /rb/unzip -t "$f"
    reject /rb/unzip -o "$f"
    $B cmp payload old
    [ ! -e payload.~256~ ]
    echo REJECTED "$f"
done
reject /rb/unzip -pt plain.zip
reject /rb/unzip -d
reject /rb/zip unused
$B cp source0 ./-l
/rb/zip -0 -- stored -l
/rb/unzip -p -- stored.zip -l >out
$B cmp out source0
$B cp old shared.~1~
for replace in no yes; do
    opts=-q
    if [ "$replace" = yes ]; then opts=-qo; fi
    /rb/unzip "$opts" writer0.zip & a=$!
    /rb/unzip "$opts" writer1.zip & b=$!
    ra=0; rb=0
    wait "$a" || ra=$?
    wait "$b" || rb=$?
    if [ "$replace" = no ]; then
        [ "$((ra+rb))" = 1 ]
        $B cmp shared "source$ra"
    else
        [ "$ra" = 0 ] && [ "$rb" = 0 ] || exit 1
        $B cmp -s shared source0 || $B cmp shared source1
    fi
    $B cmp old shared.~1~
    [ ! -e shared.~2~ ]
    [ ! -e shared.~3~ ]
    echo WRITERS "$replace" "$ra" "$rb"
done
echo ZIP_BOUNDARIES_OK
trap - EXIT
echo WAVE_PASS
exec $B sleep 100
""")


def verify(log):
    text = log.read_text()
    if "ZIP_BOUNDARIES_OK" not in text or text.count("REJECTED ")!=5 or text.count("WRITERS ")!=2:
        raise ValueError(log)


if __name__=="__main__":
    guests("zip",prepare,verify)
