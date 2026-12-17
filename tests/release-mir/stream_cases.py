"""Run reference streams through the installed archive binary in disposable Linux guests."""
import base64, bz2, gzip, io, lzma, os, shutil, subprocess, sys, tarfile, tempfile, zipfile
from pathlib import Path

sys.path.insert(0, "tests/rootfs")
from nine import boot, fixture


DATA = bytes(range(251))*263 + b"end"
PARALLEL = b"a"*(1<<20) + b"b"*(1<<20) + DATA


def verify(log):
    serial = log.read_text()
    if serial.count("STREAM_BOUNDARIES_OK") != 1 or "WAVE_PASS" not in serial or "WAVE_FAIL" in serial:
        raise ValueError((log,"guest checks incomplete"))
    for fmt,decoder in (("gzip",gzip.decompress),("bzip2",bz2.decompress),("xz",lzma.decompress),
                        ("zstd",None),("lz4",None),("legacy",None),("zip",None),("parallel",None)):
        encoded = serial.split(f"BEGIN {fmt}\n")[1].split("\nEND\n")[0]
        raw = base64.b64decode("".join(encoded.splitlines()),validate=True)
        if fmt=="zip":
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                if archive.read("reverse")!=DATA[::-1]:
                    raise ValueError("wrong second ZIP entry")
                data = archive.read("original")
        elif decoder:
            data = decoder(raw)
        else:
            command = "zstd" if fmt in ("zstd","parallel") else "lz4"
            data = subprocess.check_output([command,"-q","-dc"],input=raw)
        if data!=(PARALLEL if fmt=="parallel" else DATA):
            raise ValueError((log,fmt,"reference decode mismatch"))
    print(log.name, "8 reference decodes passed")


def prepare(root, arch, stage, packages):
    fixture(packages, root, arch)
    shutil.copy(stage/"rustbox-archive",root/"rb")
    for cmd in ("tar zip unzip gzip bzip2 xz zstd lz4 gunzip bunzip2 unxz unzstd unlz4 "
                "bzcat xzcat zstdcat lz4cat").split():
        (root/"rb"/cmd).symlink_to(os.readlink(stage/cmd))
    data = DATA
    (root/"original").write_bytes(data)
    (root/"parallel").write_bytes(PARALLEL)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf,mode="w") as archive:
        member = tarfile.TarInfo("content")
        member.size = len(data)
        archive.addfile(member,io.BytesIO(data))
    with zipfile.ZipFile(root/"input.zip","w",zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("first",data)
        archive.writestr("second",data[::-1])
    (root/"reverse").write_bytes(data[::-1])
    def pack(cmd,raw,*flags):
        return subprocess.check_output([cmd,"-q","-c",*flags],input=raw)
    meta = b"".join(bytes([n,42,77,24])+k.to_bytes(4,"little")+bytes(k)
                    for n,k in [(80,16385),(95,0)])
    for fmt,encoder in (("gzip",gzip.compress),("bzip2",bz2.compress),("xz",lzma.compress),
                        ("zstd",lambda b: pack("zstd",b)),("lz4",lambda b: pack("lz4",b))):
        stream = encoder(buf.getvalue())
        (root/("packed-"+fmt)).write_bytes(stream)
        (root/("bad-"+fmt)).write_bytes(stream[:-2])
        if fmt in ("zstd","lz4"):
            stream = meta + stream
        (root/fmt).write_bytes(stream)
        (root/("short-"+fmt)).write_bytes(stream[:-2])
    (root/"archive").write_bytes(buf.getvalue())
    (root/"legacy").write_bytes(pack("lz4",data[:16383],"-l")+pack("lz4",data[16383:],"-l"))
    (root/"invalid").write_bytes(meta + buf.getvalue())
    (root/"incomplete").write_bytes(meta[:7])
    (root/"init").write_text("""#!/bin/sh
set -eu
trap 'echo WAVE_FAIL' EXIT
B=/bin/busybox
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
cd /
send() {
    echo BEGIN "$1"
    $B base64 "$2"
    echo END
}
for cmd in gzip bzip2 xz zstd lz4; do
    /rb/tar -xOf "$cmd" content >out
    $B cmp original out
    if /rb/tar -xOf "short-$cmd" content >/dev/null; then exit 1; fi
    /rb/"$cmd" -c <original >packed
    send "$cmd" packed
    /rb/"$cmd" -dc <packed >out
    $B cmp original out
    $B cp "bad-$cmd" damaged
    $B cp reverse dst
    if /rb/"$cmd" -df -o dst damaged; then exit 1; fi
    $B cmp damaged "bad-$cmd"
    $B cmp dst reverse
    /rb/"$cmd" -dfk -o dst "packed-$cmd"
    $B cmp dst archive
    echo STREAM_OK "$cmd"
done
for pair in gzip:gunzip bzip2:bunzip2 xz:unxz zstd:unzstd lz4:unlz4 bzip2:bzcat xz:xzcat zstd:zstdcat lz4:lz4cat; do
    fmt=${pair%:*}
    cmd=${pair#*:}
    case "$cmd" in *cat) set -- ;; *) set -- -c ;; esac
    /rb/"$cmd" "$@" <"packed-$fmt" >out
    $B cmp archive out
    if /rb/"$cmd" "$@" <"bad-$fmt" >/dev/null; then exit 1; fi
done
/rb/zstd -T2 -c <parallel >packed
/rb/zstd -dc <packed >out
$B cmp parallel out
send parallel packed
/rb/lz4 -l -c <original >packed
send legacy packed
/rb/lz4 -dc <legacy >out
$B cmp original out
for bad in incomplete invalid; do
    if /rb/tar -tf "$bad" >/dev/null; then exit 1; fi
done
/rb/zip output.zip original reverse
send zip output.zip
/rb/unzip input.zip
$B cmp original first
$B cmp reverse second
echo STREAM_BOUNDARIES_OK
trap - EXIT
echo WAVE_PASS
exec $B sleep 100
""")


def guests(label,prepare,verify):
    stage,pkgs,out = map(Path,sys.argv[1:])
    for arch in ("aarch64","x86_64"):
        for mode in ("full","compact"):
            with tempfile.TemporaryDirectory(dir=out) as tmp:
                log = out/f"{arch}-{mode}-{label}.log"
                boot(Path(tmp),arch,stage/arch/mode/"usr/bin",pkgs/("virt-"+arch),
                     log,prepare,lan=False)
                verify(log)


if __name__=="__main__":
    guests("stream",prepare,verify)
