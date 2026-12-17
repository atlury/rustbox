"""Run fetch unit vectors and staged account commands inside disposable guests."""
import shutil
from offline_guest import run


def prepare(root, units):
    loader, = (root/"lib").glob("ld-musl-*.so.1")
    arch = loader.name[len("ld-musl-"):-len(".so.1")]
    deps = units/(arch+"-unknown-linux-musl/debug/deps")
    binary, = (p for p in deps.glob("rustbox_fetch-*") if not p.suffix)
    shutil.copy(binary, root/"vectors")
    return r"""
i=vectors
/vectors --test-threads=1
i=accounts
B=/bin/busybox
test ! -e /etc/passwd
$B chmod 755 /
echo 'root:x:0:0:root:/root:/bin/sh' >/etc/passwd
echo 'root:x:0:' >/etc/group
/rb/useradd -M -u 3022 demo
$B grep '^demo:x:3022:3022:' /etc/passwd
/rb/passwd -S demo | $B grep '^demo L '
for db in passwd group shadow; do $B cp "/etc/$db" "/tmp/$db"; done
if /rb/useradd -M demo; then exit 1; fi
if /rb/useradd -M -u 3022 duplicate; then exit 1; fi
for db in passwd group shadow; do $B cmp "/etc/$db" "/tmp/$db"; done
test "$($B stat -c %a /etc/shadow)" = 600
"""


run("fetch_account", "useradd passwd", prepare)
