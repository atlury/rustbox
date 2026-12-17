"""Exercise manual socket-service restart with installed rust-init as Linux PID 1."""
from pathlib import Path
import os, shutil, subprocess, sys, tempfile
sys.path.insert(0, "tests/rootfs")
from nine import boot, fixture

if sys.platform == "darwin":
    os.environ["DYLD_LIBRARY_PATH"] = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip() + "/lib"


def prepare(root, arch, binaries, packages):
    fixture(packages, root, arch)
    shutil.copy(binaries/"rust-init", root/"init")
    # A local client in the test image only. A successful connect alone
    # does not prove activation, so the observer also waits for a new PID.
    subprocess.run(["rustc", "-", "--target", arch+"-unknown-linux-musl", "-C", "linker=rust-lld",
                    "-C", "strip=symbols", "-o", root/"connect"], check=True,
                   input=b'fn main() { std::os::unix::net::UnixStream::connect("/run/worker.sock").unwrap(); }')
    (root/"etc/init.toml").write_text("""
[[service]]
name = "worker"
runlevel = "boot"
exec = "/bin/sh /worker"
restart = "never"
socket = "unix:/run/worker.sock"
condition = "!cmdline/absent_marker,path//run/allow"

[[service]]
name = "observer"
runlevel = "default"
exec = "/bin/sh /observe"
restart = "never"
""")
    (root/"worker").write_text("""set -eu
test "$LISTEN_FDS" = 1
test -S /proc/$$/fd/3
echo "$$ $(/bin/busybox readlink /proc/$$/fd/3)" >>/run/starts
exec /bin/busybox sleep 120
""")
    (root/"observe").write_text(r"""
exec >/dev/console 2>&1
set -eu
B=/bin/busybox
trap 'echo WAVE_FAIL' EXIT
test "$PPID" = 1
test "$($B readlink /proc/1/exe)" = /init
wait_for() {
    for n in $($B seq 1 150); do
        if "$@"; then return; fi
        $B sleep .1
    done
    /init ps
    exit 1
}
started() { test -f /run/starts && test "$($B wc -l </run/starts)" = "$1"; }
wait_for test -S /run/worker.sock
test ! -e /run/starts
echo ready >/run/allow
$B sleep 2
test ! -e /run/starts
/init start worker
wait_for started 1
read -r old listener </run/starts
test -d "/proc/$old"
/init restart worker
wait_for started 2
$B tail -1 /run/starts >/run/current
read -r new inherited </run/current
test "$listener" = "$inherited"
test "$new" != "$old"
test ! -e "/proc/$old"
test -d "/proc/$new"
test -S /run/worker.sock
$B rm /run/allow
wait_for test ! -e "/proc/$new"
started 2
echo ready >/run/allow
$B sleep 2
started 2
/connect
wait_for started 3
$B tail -1 /run/starts >/run/current
read -r activated inherited </run/current
test "$listener" = "$inherited"
test -d "/proc/$activated"
echo "PID 1 restarted $old as $new, reaped both, then activated $activated on $listener"
trap - EXIT
echo WAVE_PASS
""")


stage, packages, logs = map(Path, sys.argv[1:])
for arch in ("aarch64", "x86_64"):
    with tempfile.TemporaryDirectory(dir=logs) as tmp:
        boot(Path(tmp), arch, stage/arch/"full/usr/bin", packages/("virt-"+arch),
             logs/(arch+"-restart.log"), prepare, lan=False)
