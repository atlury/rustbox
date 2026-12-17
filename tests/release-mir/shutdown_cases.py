"""Run installed PID 1 to actual guest exit, including a stalled umount."""
from pathlib import Path
import shutil, sys, tempfile
sys.path.insert(0, "tests/rootfs")
from nine import boot, fixture


def prepare(root, arch, binaries, packages):
    fixture(packages, root, arch)
    shutil.copy(binaries/"rust-init", root/"init")
    (root/"etc/init.toml").write_text("""
[[service]]
name = "observer"
runlevel = "default"
exec = "/bin/sh /observe"
restart = "always"
""")
    (root/"observe").write_text("""set -eu
exec >/dev/console 2>&1
test "$PPID" = 1
test ! -f /run/already || { echo WAVE_FAIL; exit 1; }
echo "$$" >/run/already
trap 'echo STOPPED; exit 0' TERM
echo REQUEST
""" + request + """
while :; do /bin/busybox sleep .1; done
""")
    tool = root/"bin/umount"
    tool.write_text("""#!/bin/sh
exec >/dev/console 2>&1
read pid </run/already || { echo WAVE_FAIL; exit 1; }
if test "$PPID" != 1 || test "$*" != "-a -r" || test -d /proc/$pid; then
    echo WAVE_FAIL
    exit 1
fi
echo WAVE_PASS
""" + outcome + "\n")
    tool.chmod(0o755)


stage, packages, logs = map(Path, sys.argv[1:])
for arch in ("aarch64","x86_64"):
    for name, request, outcome, result, last in [
        ("power", "/init shutdown", "exit 0", "Unmount helper completed", "Powering off..."),
        ("reboot", ": >/run/rust-init/reboot; : >/run/rust-init/shutdown",
         "exit 7", "umount -a -r failed", "Rebooting..."),
        ("timeout", "kill -TERM 1", "exec /bin/busybox sleep 60",
         "umount -a -r timed out", "Powering off..."),
    ]:
        log = logs/(arch+"-"+name+".log")
        with tempfile.TemporaryDirectory(dir=logs) as tmp:
            boot(Path(tmp), arch, stage/arch/"full/usr/bin", packages/("virt-"+arch),
                 log, prepare, lan=False, until_exit=True)
        data = log.read_text(errors="replace")
        kernel = "reboot: Restarting system" if name == "reboot" else "reboot: Power down"
        marks = ["REQUEST", "STOPPED", "WAVE_PASS", result, last, kernel]
        if any(data.count(m)!=1 for m in marks) or sorted(marks,key=data.find)!=marks:
            raise ValueError(log)
        print(arch, name, result, last, flush=True)
