"""Check observable effects in a disposable Linux guest using BusyBox and host zstd."""
import subprocess
from offline_guest import run


def prepare(root, _):
    raw = bytes(range(256))*257
    frame = subprocess.check_output(["zstd", "-qc", "--check"], input=raw)
    (root/"raw").write_bytes(raw)
    (root/"complete").write_bytes(frame)
    for cut in (1, 4, 7, len(frame)-1):
        (root/f"cut{cut}").write_bytes(frame[:cut])
    return r"""
cd /tmp
B=/bin/busybox
snapshot() { $B stat -c '%d:%i:%a:%s:%Y:%Z' "$@"; }
$B cp /raw src
printf old >dst
before=$(snapshot src dst)
for op in cp mv install; do
    for opt in '' -T; do
        for spelling in / // /. /./ //./. /.///; do
            for name in dst absent; do
                i=$op-$opt-$name-$spelling
                if /rb/$op $opt src "$name$spelling" 2>/dev/null; then exit 1; else test $? = 1; fi
                test "$(snapshot src dst)" = "$before"
                test ! -e absent
                $B cmp /raw src
                test "$($B cat dst)" = old
            done
        done
    done
done
i=inherit
observe='read -r word <&9 || exit 1; echo "$word"; /bin/busybox grep -E "^Max (cpu time|address space)" /proc/self/limits'
for op in env nice nohup 'timeout 10'; do
    i=$op
    printf 'live\n' | /rb/$op /bin/sh -c "$observe" 9<&0 </dev/null >got
    printf 'live\n' | /bin/sh -c "$observe" 9<&0 </dev/null >want
    test "$($B wc -l <want)" = 3
    $B cmp got want
done
i=sort
printf 'b\na\n' >rows
if /rb/sort -o dst rows absent 2>/dev/null; then exit 1; fi
test "$(snapshot src dst)" = "$before"
test "$($B cat dst)" = old
/rb/sort -o rows rows
printf 'a\nb\n' >sorted
$B cmp rows sorted
i=archive
for file in /cut*; do
    $B cp "$file" bad.zst
    if /rb/zstd -df -o dst bad.zst 2>/dev/null; then exit 1; fi
    $B cmp "$file" bad.zst
    test "$(snapshot src dst)" = "$before"
    test "$($B cat dst)" = old
    set -- dst.~*~
    test ! -e "$1"
done
/rb/zstd -dfk -o dst /complete
$B cmp /raw dst
"""


run("compose", "cp mv install env nice nohup timeout sort zstd", prepare)
