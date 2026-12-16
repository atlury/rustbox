"""Check installed predicates and search tools in disposable Linux guests."""
from pathlib import Path
import shlex, shutil, subprocess, sys, tempfile
sys.path.insert(0, "tests/rootfs")
from nine import boot, fixture

stage, packages, logs, gnu = map(Path, sys.argv[1:])


def cases():
    for a in "-3 0 5".split():
        for b in "-2 0 7".split():
            for op in "-eq -ne -lt -le -gt -ge".split():
                yield ["test", a, op, b]
            for op in "+ - * / % < = >".split():
                yield ["expr", "--", a, op, b]
    for p in range(7):
        for n in range(6):
            yield ["expr", "substr", "abcde", str(p), str(n)]
    for a in ("", "x"):
        for b in ("", "y"):
            for op in ("-a", "-o"):
                yield ["test", a, op, b]
    for op in ("&", "|"):
        for a in ("0", "1"):
            yield ["expr", a, op, "1", "/", "0"]
    for pattern in ("a.*", "b", r"a\(.*\)", "a*"):
        yield ["expr", "abc", ":", pattern]


def prepare(root, arch, binaries, pkgs):
    fixture(pkgs, root, arch)
    shutil.copy(binaries / "rustbox-primitives", root / "rb")
    for name in "test [ expr find locate updatedb xargs".split():
        (root / "rb" / name).symlink_to("rustbox-primitives")
    script = """#!/bin/sh
set -eu
export LC_ALL=C PATH=/rb:/bin
i=0
trap 'echo BAD-$i; echo WAVE_FAIL; exec /bin/busybox sleep 200' EXIT
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t devtmpfs devtmpfs /dev
"""
    for i, argv in enumerate(cases(), 1):
        p = subprocess.run([gnu / argv[0], *argv[1:]], env={"LC_ALL":"C"},
                           capture_output=True, timeout=5)
        assert p.returncode in (0,1,2) and p.stdout in (b"", p.stdout.rstrip(b"\n")+b"\n")
        (root / str(i)).write_bytes(p.stdout)
        script += f"""i={i}; s=0; /rb/{shlex.join(argv)} >got 2>err || s=$?
[ "$s" = {p.returncode} ]; /bin/busybox cmp got {i}
"""
    # Force a long positive and negative prefix delta in the index.
    long = "x"*140
    d = root / "data"
    (d / long).mkdir(parents=True)
    for name, size in [("a b", 0), ("a.c", 1), (long+"/a.c", 512), (long+"/b", 513), ("z", 1024)]:
        (d / name).write_bytes(b"x"*size)
        (d / name).chmod(0o640)
    (root / "init").write_text(script + r'''
i=find
/rb/[ -f /data/z ]
/rb/test /data/z -ef /data/./z
for level in 0 1 2 3; do
    find -O$level /data -type f -size 1b -name '*.c' -printf '%s\n' >got
    [ "$(/bin/busybox sort -n got)" = "1
512" ]
    find -O$level /data -type f -perm -0400 -size +1b -printf '%f\n' >got
    [ "$(/bin/busybox sort got)" = "b
z" ]
    find -O$level /data -name 'x*' -prune -o -type f -name '*.c' -print >got
    [ "$(/bin/busybox cat got)" = /data/a.c ]
done
find /data -name 'a b' -printf '%P:%h:%m:%y' >got
[ "$(/bin/busybox cat got)" = 'a b:/data:640:f' ]
find /data -type f -print0 >paths
i=xargs
xargs -0 -P2 -n1 /bin/busybox echo <paths >got
[ "$(/bin/busybox wc -l <got)" = 5 ]
/bin/busybox grep -qx '/data/a b' got
printf '"one two" a\\ b\n' | xargs -n1 /bin/busybox echo >got
[ "$(/bin/busybox cat got)" = "one two
a b" ]
for pair in 0:0 1:123 127:123 255:124; do
    s=0
    echo token | xargs /bin/sh -c "exit ${pair%:*}" || s=$?
    [ "$s" = "${pair#*:}" ]
done
i=locate
updatedb -U /data -o /index
locate -0 -d /index /data >got
find /data -print0 >want
/bin/busybox sort -z got >a
/bin/busybox sort -z want >b
/bin/busybox cmp a b
[ "$(locate -d /index -c '*.c')" = 2 ]
/bin/busybox cp index saved
if updatedb -U /absent -o /index; then exit 1; fi
/bin/busybox cmp saved index
trap - EXIT
echo WAVE_PASS
exec /bin/busybox sleep 200
''')


for arch in ("aarch64", "x86_64"):
    log = logs / (arch+"-predicates.log")
    with tempfile.TemporaryDirectory(dir=logs) as tmp:
        boot(Path(tmp), arch, stage / arch / "full/usr/bin", packages / ("virt-"+arch),
             log, prepare, lan=False)
    result = log.read_text()
    if "WAVE_PASS" not in result or "BAD" in result or "Kernel panic" in result:
        raise SystemExit(result[-1200:])
    print(arch, len(list(cases())), "comparisons and search checks passed")
