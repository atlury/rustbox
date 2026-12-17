"""Observe module state using the disposable Linux guest's own kernel and modules."""
import gzip, os, shutil, subprocess
from stream_cases import fixture, guests


def prepare(root,arch,stage,packages):
    fixture(packages,root,arch,("loop","ext4","mbcache","jbd2","crc16","fat","msdos","vfat"))
    (root/"loop.ko.gz").write_bytes(gzip.compress((root/"loop.ko").read_bytes()))
    shutil.copy(stage/"rustbox-archive",root/"rb")
    for cmd in "gzip depmod insmod rmmod modprobe lsmod".split():
        (root/"rb"/cmd).symlink_to(os.readlink(stage/cmd))
    (root/"init").write_text("""#!/bin/sh
set -eu
B=/bin/busybox
trap 'echo WAVE_FAIL; exec /bin/busybox sleep 100' EXIT
$B mount -t proc proc /proc
$B mount -t sysfs sys /sys
$B mount -t devtmpfs dev /dev
cd /
ver=$($B uname -r)
echo KERNEL "$ver"
dir=/lib/modules/$ver
$B mkdir -p "$dir"
for m in loop ext4 mbcache jbd2 crc16 crc32c_generic fat msdos vfat; do
    $B mv /$m.ko "$dir/"
done
/rb/depmod "$ver"
loaded() {
    test -d "/sys/module/$1"
    $B grep -q "^$1 " /proc/modules
    /rb/lsmod | $B grep -q "^$1 "
}
absent() {
    test ! -e "/sys/module/$1"
    if $B grep -q "^$1 " /proc/modules; then exit 1; fi
}
absent loop
/rb/insmod -n "$dir/loop.ko" max_loop=2
absent loop
/rb/insmod "$dir/loop.ko" max_loop=2
loaded loop
test "$($B cat /sys/module/loop/parameters/max_loop)" = 2
if /rb/insmod "$dir/loop.ko"; then exit 1; fi
loaded loop
/rb/modprobe loop
/rb/rmmod -n loop
loaded loop
/rb/rmmod loop
absent loop
if /rb/rmmod loop; then exit 1; fi
absent loop
echo LOOP_OK
# This fixture is built without in-kernel decompression.
test ! -e /sys/module/compression
if /rb/insmod /loop.ko.gz max_loop=3; then exit 1; fi
absent loop
/rb/gzip -dk /loop.ko.gz
$B cmp /loop.ko "$dir/loop.ko"
/rb/insmod /loop.ko max_loop=3
loaded loop
test "$($B cat /sys/module/loop/parameters/max_loop)" = 3
/rb/rmmod loop
absent loop
echo USER_DECODE_OK
/rb/insmod "$dir/crc32c_generic.ko"
deps="ext4 jbd2 mbcache crc16"
/rb/modprobe -D ext4
for m in $deps; do absent "$m"; done
/rb/modprobe ext4
for m in $deps; do loaded "$m"; done
test -d /sys/module/jbd2/holders/ext4
if /rb/rmmod jbd2; then exit 1; fi
for m in $deps; do loaded "$m"; done
for m in $deps; do
    /rb/modprobe -r "$m"
    absent "$m"
done
echo DEPENDENCIES_OK
# The initial state here is established explicitly in place of boot loading.
observe() {
    cmd=$1
    arg=$2
    ok=1
    if test "$cmd" != init; then /rb/"$cmd" "$arg" || ok=0; fi
    bits=""
    for mod in fat msdos vfat; do
        if test -d "/sys/module/$mod"; then
            loaded "$mod"
            bits="$bits 1"
        else
            absent "$mod"
            bits="$bits 0"
        fi
    done
    for mod in msdos vfat; do
        holder="/sys/module/fat/holders/$mod"
        if test -d "/sys/module/$mod"; then test -d "$holder"; else test ! -e "$holder"; fi
    done
    echo "RBMOD $cmd $arg $ok$bits"
}
/rb/modprobe vfat
/rb/modprobe msdos
observe init both
observe rmmod fat
observe rmmod vfat
observe rmmod fat
observe rmmod msdos
observe rmmod fat
observe modprobe msdos
observe modprobe vfat
observe modprobe msdos
observe rmmod msdos
observe rmmod vfat
observe rmmod fat
for m in fat msdos vfat; do observe rmmod "$m"; done
for m in vfat vfat; do observe modprobe "$m"; done
observe rmmod fat
observe rmmod msdos
observe modprobe msdos
observe modprobe vfat
observe rmmod vfat
observe modprobe msdos
for m in vfat msdos msdos vfat; do observe rmmod "$m"; done
for m in msdos vfat; do
    observe modprobe "$m"
    observe rmmod "$m"
done
observe rmmod fat
# Join both real consumers before releasing either.
for round in 1 2 3 4; do
    /rb/modprobe msdos & x=$!
    /rb/modprobe vfat & y=$!
    wait "$x"
    wait "$y"
    loaded fat
    for m in msdos vfat; do loaded "$m"; test -d "/sys/module/fat/holders/$m"; done
    /rb/rmmod msdos & x=$!
    /rb/rmmod vfat & y=$!
    wait "$x"
    wait "$y"
    absent msdos
    absent vfat
    /rb/rmmod fat
    absent fat
done
echo SHARED_OK
trap - EXIT
echo WAVE_PASS
exec $B sleep 100
""")


def verify(log):
    lines = log.read_text().splitlines()
    version, = [line.split()[1] for line in lines if line.startswith("KERNEL ")]
    errors = [line for line in lines if "Linux errno" in line]
    if errors!=[f"insmod: /lib/modules/{version}/loop.ko: Linux errno 17",
                "rmmod: loop: Linux errno 2","insmod: /loop.ko.gz: Linux errno 95",
                "rmmod: jbd2: Linux errno 11",*(["rmmod: fat: Linux errno 11"]*2),
                *(f"rmmod: {m}: Linux errno {e}" for m,e in (
                    ("fat",2),("msdos",2),("vfat",2),("fat",11),("msdos",2),
                    ("vfat",2),("msdos",2),("vfat",2)))]:
        raise ValueError((log,errors))
    subprocess.run(["lean","--run","proofs/ModuleLifetime.lean","--matrix",log],check=True)
    for marker in ("LOOP_OK","USER_DECODE_OK","DEPENDENCIES_OK","SHARED_OK","WAVE_PASS"):
        if lines.count(marker)!=1 or "WAVE_FAIL" in lines:
            raise ValueError((log,marker))


if __name__=="__main__":
    guests("kernel",prepare,verify)
