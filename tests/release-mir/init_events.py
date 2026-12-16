"""Boot staged rust-init as PID 1 in offline, disposable Linux guests."""
from pathlib import Path
import re
import shutil
import sys
import tempfile

sys.path.insert(0, "tests/rootfs")
from nine import boot, fixture

def prepare(root, arch, stage, packages):
    fixture(packages, root, arch)
    shutil.copy(stage / "rust-init", root / "init")
    # The kernel and modules come from the same local virt package.
    release = re.search(rb"vermagic=([a-zA-Z0-9_.+-]+) ", (root / "libcrc32c.ko").read_bytes())[1].decode()
    modules = root / "lib/modules" / release / "kernel"
    modules.mkdir(parents=True)
    for name in ("crc32c_generic.ko", "libcrc32c.ko"):
        (root / name).rename(modules / name)
    (root / "sbin").mkdir()
    shutil.copy(stage / "rustbox-archive", root / "sbin")
    for tool in ("modprobe", "depmod"):
        (root / "sbin" / tool).symlink_to("rustbox-archive")
    (root / "etc/features.d").mkdir()
    (root / "etc/initramfs.conf").write_text('features="crc"\n')
    (root / "etc/features.d/crc.modules").write_text("kernel/crc32c_generic.ko\n")
    (root / "etc/modules").write_text("libcrc32c # boot test\n")
    (root / "etc/fstab").write_text("tmpfs /testfs tmpfs size=1m 0 0\ntmpfs /skip tmpfs noauto 0 0\n")
    units = root / "etc/rust-init"
    for sub in ("package/services", "services", "enabled", "sv/setup-only"):
        (units / sub).mkdir(parents=True)
    unit = '[[service]]\nname="order"\nexec="/bin/sh /probe {}"\nrunlevel="boot"\noneshot=true\n'
    for filename, action in (("services/z.toml", "ok"), ("services/a.toml", "wrong"),
                             ("package/services/z.toml", "wrong")):
        (units / filename).write_text(unit.format(action))
    (units / "enabled/order").touch()
    setup = units / "sv/setup-only/setup"
    setup.write_text("#!/bin/sh\n: >/run/setup-done\n")
    setup.chmod(0o755)
    (root / "etc/init.toml").write_text("""[system]
boot_mode = "sys"
[[service]]
name = "prereq"
exec = "/bin/sh /probe first"
runlevel = "boot"
oneshot = true
[[service]]
name = "worker"
exec = "/bin/sh /probe worker"
runlevel = "default"
depends = ["prereq"]
condition = "usr/allow,!usr/absent"
[[service]]
name = "driver"
exec = "/bin/sh /probe driver"
runlevel = "default"
depends = ["prereq"]
[[timer]]
name = "stamp"
exec = "/bin/sh /probe timer"
on_boot = "1s"
""")
    (root / "probe").write_text("""set -eu
exec >/dev/console 2>&1
case "$1" in
    ok|wrong) echo "$1" >>/run/order; exit ;;
    first) : >/run/first; exit ;;
    worker) echo $$ >>/run/live; exec /bin/busybox sleep 90 ;;
    timer) : >/run/timer; exit ;;
esac
trap 'echo BAD; echo WAVE_PASS' EXIT
until_true() {
    tries=0
    until "$@"; do
        tries=$((tries + 1))
        [ "$tries" -lt 100 ] || { echo "timeout $*"; exit 1; }
        /bin/busybox sleep 0.1
    done
}
launched() {
    [ -s /run/live ] || return 1
    pid=$(/bin/busybox tail -1 /run/live)
    [ "$pid" != "$1" ] && [ -d "/proc/$pid" ]
}
[ -f /run/first ]
[ "$(/bin/busybox cat /run/order)" = ok ]
until_true test -f /run/setup-done
/bin/busybox grep '^tmpfs /testfs tmpfs ' /proc/mounts
[ ! -e /skip ]
/bin/busybox grep '^crc32c_generic ' /proc/modules
/bin/busybox grep '^libcrc32c ' /proc/modules
[ -s "/lib/modules/$(/bin/busybox uname -r)/modules.dep" ]
[ ! -e /run/live ]
/init cond set allow
until_true launched 0
old=$pid
/init restart worker
until_true launched "$old"
until_true test ! -d "/proc/$old"
/init stop worker
until_true test ! -d "/proc/$pid"
/init cond clear allow
/bin/busybox sleep 2
/init cond set allow
/bin/busybox sleep 2
[ "$(/bin/busybox tail -1 /run/live)" = "$pid" ]
/init start worker
until_true launched "$pid"
/init cond clear allow
until_true test ! -d "/proc/$pid"
/init cond set allow
until_true launched "$pid"
[ "$(/bin/busybox wc -l </run/live)" -eq 4 ]
[ -f /run/timer ]
trap - EXIT
echo WAVE_PASS
""")

stage, packages, logs = map(Path, sys.argv[1:])
for arch in ("aarch64", "x86_64"):
    log = logs / (arch + "-events.log")
    with tempfile.TemporaryDirectory(dir=logs) as temp:
        boot(Path(temp), arch, stage / arch / "full/usr/bin", packages / ("virt-" + arch),
             log, prepare, lan=False)
    result = log.read_text()
    if "WAVE_PASS" not in result or "BAD" in result:
        raise SystemExit(result[-1800:])
    print(arch, "PID 1 service events passed")
