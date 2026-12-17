"""Hand-encode matches, compare bytes with lz4 and exercise concurrent publication."""
import base64, gzip, os, shutil, subprocess, sys
from pathlib import Path
from stream_cases import fixture, guests

proofs = None


def lengths(n):
    return b"" if n<15 else b"\xff"*((n-15)//255)+bytes([(n-15)%255])


def record(data):
    return len(data).to_bytes(4,"little")+data


def streams(sizes=None):
    # One distance per block. Independently expand references one byte
    # at a time, including matches that read newly written history.
    blocks,plain = bytearray(),bytearray()
    for d in (*range(1,19),31,32,63,64,65,269,270,271):
        for n in (4,15,16,17,18,19,20,63,64,65,273,274,275,4096):
            if sizes is not None:
                sizes.extend((d+n+8).to_bytes(4,"little"))
            seed = bytes((i*37+d)%251 for i in range(d))
            token = min(d,15)*16+min(n-4,15)
            blocks.extend(record(bytes([token])+lengths(d)+seed+d.to_bytes(2,"little")+
                                 lengths(n-4)+b"\x80lastbyte"))
            plain.extend(seed)
            for _ in range(n):
                plain.append(plain[-d])
            plain.extend(b"lastbyte")
    return plain,b"\x02\x21\x4c\x18"+blocks,b"\x04\x22\x4d\x18\x60\x40\x82"+blocks+bytes(4)


def vectors(root):
    # Cross-check the 256 complete multi-sequence blocks with upstream lz4.
    encoded,plain = bytearray(b"\x02\x21\x4c\x18"),bytearray()
    tags = []
    for line in (root/"vectors").read_text().splitlines():
        h,n,limit,ok,*data = map(int,line.split())
        if not h and ok and data[:2]==[240,1]:
            encoded.extend(record(bytes(data[:n])))
            plain.extend(data[n:])
            tags.append(data[20])
    frame = b"\x04\x22\x4d\x18\x60\x40\x82"+encoded[4:]+bytes(4)
    if tags != list(range(256)):
        raise ValueError("missing LZ4 tags")
    for name,data in (("tags.legacy",encoded),("tags.frame",frame)):
        if subprocess.check_output(["lz4","-qdc"],input=data)!=plain:
            raise ValueError((name,"LZ4 reference mismatch"))
        (root/name).write_bytes(data)
    (root/"tags.expected").write_bytes(plain)


def prepare(root,arch,stage,packages):
    fixture(packages,root,arch)
    shutil.copy(stage/"rustbox-archive",root/"rb")
    for cmd in ("lz4","gzip","gunzip","unlz4"):
        (root/"rb"/cmd).symlink_to(os.readlink(stage/cmd))
    if proofs:
        shutil.copy(proofs/arch/(arch+"-lzvectors.cases"),root/"vectors")
        vectors(root)
    sizes = bytearray()
    plain,legacy,frame = streams(sizes)
    (root/"sizes").write_bytes(sizes)
    env = os.environ.copy()
    if "RUSTBOX_LLVM_LIB" in env:
        env["DYLD_LIBRARY_PATH"] = env["RUSTBOX_LLVM_LIB"]
    subprocess.run(["rustc","--edition=2024","-O","-Coverflow-checks=yes","-Clinker=rust-lld",
                    "--target",arch+"-unknown-linux-musl","tests/release-mir/lz_bounds.rs",
                    "-o",root/"bounds"],check=True,env=env)
    for name,stream in (("legacy",legacy),("frame",frame)):
        if subprocess.check_output(["lz4","-qdc"],input=stream)!=plain:
            raise ValueError(name)
        (root/name).write_bytes(stream)
    (root/"-one.lz4").write_bytes(frame)
    (root/"-two.lz4").write_bytes(legacy)
    (root/"-dash.gz").write_bytes(gzip.compress(plain))
    for name,data in (("a",plain),("b",plain[::-1])):
        (root/name).write_bytes(data)
        (root/(name+".gz")).write_bytes(gzip.compress(data))
    for i,block in enumerate((b"\x10",b"\x10a\x00\x00",b"\x10a\x02\x00",b"\x1fa\x01\x00\xff")):
        (root/f"bad{i}").write_bytes(legacy[:4]+record(block))
    (root/"init").write_text("""#!/bin/sh
set -eu
B=/bin/busybox
trap 'echo WAVE_FAIL; exec /bin/busybox sleep 100' EXIT
$B mount -t proc proc /proc
$B mount -t devtmpfs dev /dev
cd /
/bounds
if test -e vectors; then
    for f in tags.legacy tags.frame; do
        /rb/lz4 -dc "$f" >out
        $B cmp tags.expected out
    done
    echo ALL_TAGS_OK
fi
for f in legacy frame; do
    /rb/lz4 -dc "$f" >out
    $B cmp a out
done
for f in bad*; do
    if /rb/lz4 -df -o out "$f"; then exit 1; fi
    $B cmp a out
done
echo MATCH_OK
$B cp a.gz src.gz
echo occupied >src.gz.~1~
for flags in -dc "--stdout -d" "-d -o -"; do
    /rb/gzip $flags src.gz >out
    $B cmp a out
    $B cmp src.gz a.gz
    test ! -e src
done
for flags in -dk "-d --rm --keep"; do
    /rb/gzip $flags src.gz
    $B cmp a src
    $B cmp src.gz a.gz
    $B rm src
done
/rb/gzip -dk --rm src.gz
test ! -e src.gz
$B cmp a src
test "$($B cat src.gz.~1~)" = occupied
echo RETENTION_OK
batch() {
    for path in "$@"; do
        $B stat -c 'PARENT %d %i' "$($B dirname "$path")"
    done
    rc=0
    /rb/gzip -df "$@" || rc=$?
    echo BATCH "$rc" "$@"
}
$B cp a.gz first.gz
$B cp a.gz one.tgz
$B cp b.gz one.tar.gz
batch first.gz one.tgz ./one.tar.gz
test $rc = 1
test ! -e first && test ! -e one.tar || exit 1
$B cmp a.gz first.gz
$B cmp a.gz one.tgz
$B cmp b.gz one.tar.gz
$B cp a one.tar
batch //one.tar.gz one.tgz
test $rc = 1
$B cmp a one.tar
$B cmp a.gz one.tgz
$B cmp b.gz one.tar.gz
$B mkdir other
$B mv one.tar.gz other/
batch one.tgz other/one.tar.gz
test $rc = 0
test ! -e one.tgz
test ! -e other/one.tar.gz
$B cmp a one.tar
$B cmp b other/one.tar
echo COLLISION_OK
/rb/unlz4 -f -- -one.lz4 -two.lz4
$B cmp a ./-one
$B cmp a ./-two
$B cmp frame ./-one.lz4
$B cmp legacy ./-two.lz4
/rb/gunzip -c -- -dash.gz b.gz >pair
$B cat a b >want
$B cmp pair want
/rb/gzip -T2dc6 a.gz >out
$B cmp a out
if /rb/gzip --stdout --output x a; then exit 1; fi
if /rb/lz4 -lT2 a; then exit 1; fi
test ! -e x
/rb/lz4 -l -12 --favor-decSpeed stdin stdout <a >packed
echo BEGIN_KBUILD
$B base64 packed
echo END_KBUILD
exec 3<out
$B dd bs=7 count=1 <&3 >old 2>/dev/null
/rb/gzip -dfk -o out b.gz
$B cat <&3 >>old
exec 3<&-
$B cmp old a
$B cmp out b
echo PINNED_OK
for flags in -dk -dfk; do
    $B rm out
    /rb/gzip "$flags" -o out a.gz & x=$!
    /rb/gzip "$flags" -o out b.gz & y=$!
    a=0; b=0
    wait "$x" || a=$?
    wait "$y" || b=$?
    if test "$flags" = -dk; then
        test $((a+b)) = 1
        if test "$a" = 0; then $B cmp out a; else $B cmp out b; fi
    else
        test $((a+b)) = 0
        $B cmp -s out a || $B cmp out b
    fi
    for tmp in out.~*; do test ! -e "$tmp"; done
done
echo WRITERS_OK
trap - EXIT
echo WAVE_PASS
exec $B sleep 100
""")


def batches(log, lines):
    # Guest parent identities and exit codes, with independent gzip name rules.
    from launch_path import observations
    parents,claims = [],[]
    for line in lines:
        if line.startswith("PARENT "):
            dev,ino = map(int,line.split()[1:])
            parents.append((dev,ino))
        if line.startswith("BATCH "):
            _,rc,*args = line.split()
            if len(args)!=len(parents) or rc not in ("0","1"):
                raise ValueError((log,line))
            keys = []
            for (d,i),arg in zip(parents,args):
                name = Path(arg).name
                leaf = name[:-4]+".tar" if name.endswith(".tgz") else name.removesuffix(".gz")
                keys.append(f"outputKey {d} {i} {list(leaf.encode())}")
            claims.append(f'example : scan [] [{",".join(keys)}] = {str(rc=="0").lower()} := by decide +kernel')
            parents.clear()
    if parents:
        raise ValueError((log,"extra parents"))
    observations("compressionjob",proofs,log,claims,3)


def verify(log):
    lines = log.read_text().splitlines()
    encoded = "".join(lines[lines.index("BEGIN_KBUILD")+1:lines.index("END_KBUILD")])
    raw = base64.b64decode(encoded,validate=True)
    if raw[:4]!=b"\x02\x21\x4c\x18" or subprocess.check_output(["lz4","-qdc"],input=raw)!=streams()[0]:
        raise ValueError((log,"Kbuild stream"))
    if proofs and (lines.count("LZ_VECTORS 532 1804 2080")!=1 or lines.count("ALL_TAGS_OK")!=1):
        raise ValueError((log,"Lean corpus"))
    if proofs:
        batches(log,lines)
    for marker in ("LZ_BOUNDS 364","MATCH_OK","RETENTION_OK","COLLISION_OK","PINNED_OK","WRITERS_OK","WAVE_PASS"):
        if lines.count(marker)!=1 or "WAVE_FAIL" in lines:
            raise ValueError((log,marker))


if __name__=="__main__":
    proofs = Path(sys.argv.pop()) if len(sys.argv)==5 else None
    guests("lz",prepare,verify)
