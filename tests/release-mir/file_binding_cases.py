"""Check status and persistent state using independent guest observers."""
from offline_guest import run


def prepare(root, _):
    payload = bytes(range(256))*257
    (root/"input").write_bytes(payload)
    (root/"slice").write_bytes(payload[511:1533])
    return """
B=/bin/busybox
cd /tmp
for op in cp mv install; do
    for suffix in / // /.; do
        i=$op-$suffix
        $B cp /input src
        printf keep >dst
        if /rb/$op src "dst$suffix" 2>/dev/null; then exit 1; fi
        $B cmp src /input
        test "$($B cat dst)" = keep
    done
done
i=null
/rb/cp /dev/null empty
test -f empty && test ! -s empty || exit 1
/rb/install -m 644 /dev/null installed
test "$($B stat -c '%a:%s' installed)" = 644:0
i=transfer
/rb/dd if=/input of=out bs=511 skip=1 count=2
$B cmp /slice out
/rb/sync out
/rb/sync -d out
/rb/tee other <out >copy
$B cmp /slice other
$B cmp /slice copy
/rb/truncate -s 511 other
test "$($B stat -c %s other)" = 511
i=links
/rb/mkdir -p d/sub
/rb/ln out d/sub/linked
/rb/chmod 640 d/sub/linked
test "$($B stat -c '%a:%h' out)" = 640:2
/rb/rm d/sub/linked
/rb/rmdir d/sub d
test "$($B stat -c %h out)" = 1
i=split
/rb/split -b 8192 /input piece
$B cat piece* >joined
$B cmp joined /input
test "$($B stat -c %s pieceai)" = 256
i=environment
/rb/env -i KEY=kept /bin/busybox env >vars
test "$($B cat vars)" = KEY=kept
"""


run("file_binding", "cp mv install dd sync tee truncate mkdir ln chmod rm rmdir split env", prepare)
