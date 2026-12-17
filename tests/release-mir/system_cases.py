"""Exercise process tools with the existing offline guest suite."""
from pathlib import Path
from offline_guest import run


def prepare(root, gnu):
    (root/"process.sh").write_bytes(Path("tests/rootfs/wave-process.sh").read_bytes())
    for name in ("true id cat sleep grep stat mount umount ln chmod readlink touch mkdir "
                 "cmp rm rmdir sort seq awk uname").split():
        (root/"bin"/name).symlink_to("busybox")
    return r"""
i=process
mount -t sysfs sysfs /sys
/bin/sh /process.sh
i=memory
for unit in b k m g; do
    free -t$unit >mem
    awk 'NR==2 {m=$2; d=$2-$3-$7; if (d<0 || d>1) exit 1}
         NR==3 {s=$2; d=$2-$3-$4; if (d<0 || d>1) exit 1}
         NR==4 {d=$2-m-s; if (d<0 || d>1) exit 1}
         END {if (NR!=4) exit 1}' mem
done
[ "$(free -k | awk 'NR==2 {print $2}')" = "$(awk '/MemTotal:/ {print $2}' /proc/meminfo)" ]
i=cpu
lscpu >cpu
grep -Eq "^Architecture: +$(uname -m)$" cpu
[ "$(sysctl -n kernel.ostype)" = Linux ]
i=helpers
[ "$(which free)" = /rb/free ]
# Static ET_EXEC on ARM64, static PIE on x86_64.
case "$(uname -m)" in
aarch64)
    rc=0
    ldd /rb/rustbox-primitives >deps 2>err || rc=$?
    [ "$rc" = 1 ] && [ ! -s deps ] && grep -q 'not a native dynamic executable' err || exit 1 ;;
x86_64)
    ldd /rb/rustbox-primitives >deps
    grep -q 'statically linked' deps ;;
esac
i=musl
ldd /bin/busybox >deps
/lib/ld-musl-$(uname -m).so.1 --list /bin/busybox >ref
for f in ref deps; do awk '{print $1}' "$f" >"$f.names"; done
[ -s deps.names ]
cmp ref.names deps.names
rc=0
ldd /bin/busybox >/dev/full 2>err || rc=$?
[ "$rc" = 1 ] && [ -s err ] || exit 1
i=lock
rc=0
flock /tmp/lock /bin/sh -c '/rb/flock -n /tmp/lock /bin/true' || rc=$?
[ "$rc" = 1 ]
flock -n /tmp/lock /bin/true
watch -xt -q 1 -n 0.1 /bin/busybox echo ready >log
grep -q ready log
i=limits
prlimit -n=4096 /bin/sh -c '[ "$(ulimit -n)" = 4096 ]'
"""


run("system", "setsid time setpriv lsns top pmap iostat fuser setcap getcap efivar efibootmgr "
    "rsync free lscpu sysctl which ldd flock watch prlimit", prepare)
