"""Exercise launch failures and manual socket-service restart with installed rust-init as Linux PID 1."""
from pathlib import Path
import os, shutil, subprocess, sys, tempfile
sys.path.insert(0, "tests/rootfs")
from nine import boot, fixture

if sys.platform == "darwin":
    os.environ["DYLD_LIBRARY_PATH"] = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip() + "/lib"


def prepare(root, arch, binaries, packages):
    fixture(packages, root, arch)
    shutil.copy(binaries/"rust-init", root/"init")
    # Local Unix socket peers in the test image only. A successful connect alone
    # does not prove activation, so the observer also waits for a new PID.
    subprocess.run(["rustc", "-", "--target", arch+"-unknown-linux-musl", "-C", "linker=rust-lld",
                    "-C", "strip=symbols", "-o", root/"connect"], check=True,
                   input=br'''
use std::{io::{Read, Write}, os::unix::net::{UnixListener, UnixStream}, process::{Command, Stdio}};
fn main() {
    if let Some(path) = std::env::args().nth(1) {
        UnixStream::connect(path).unwrap();
        return;
    }
    let path = "/run/rust-init/ctl.sock";
    let server = UnixListener::bind(path).unwrap();
    for (reply, code, text) in [
        ("OK\n", 0, "start requested for 'probe'"), ("OK", 0, "start requested for 'probe'"),
        ("OK accepted\n", 0, "accepted"), ("OK\nline1\nline2", 0, "line1\nline2"),
        ("ERR refused\n", 1, "refused"), ("ERR busy\n", 0, "Start requested for 'probe'"),
        ("", 0, "Start requested for 'probe'"), ("O", 1, "O"), ("OKAY", 1, "OKAY"),
    ] {
        let child = Command::new("/init").args(["start","probe"])
            .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let (mut channel, _) = server.accept().unwrap();
        let mut request = String::new();
        channel.read_to_string(&mut request).unwrap();
        assert_eq!(request, "start probe\n");
        channel.write_all(reply.as_bytes()).unwrap();
        drop(channel);
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(code));
        let (wanted, other) = if code == 0 { (out.stdout,out.stderr) } else { (out.stderr,out.stdout) };
        assert!(other.is_empty());
        assert_eq!(String::from_utf8(wanted).unwrap().trim_end(),
                   if code == 0 { text.into() } else { format!("ERROR: {}",text) });
    }
    std::fs::remove_file(path).unwrap();
    println!("CONTROL_REPLY_OK");
}''')
    (root/"etc/init.toml").write_text("""
[[service]]
name = "sink"
exec = "/bin/sh /sink"
runlevel = "boot"
restart = "never"

[[service]]
name = "worker"
log_service = "sink"
runlevel = "boot"
exec = "/bin/sh /worker"
restart = "never"
socket = "unix:/run/worker.sock"
condition = "!cmdline/absent_marker,path//run/allow"

[[service]]
name = "direct"
runlevel = "default"
exec = "/bin/busybox true"
tty = "/invalid"
restart = "never"

[[service]]
name = "badsetup"
runlevel = "default"
setup_exec = "/bin/sh /setup"
exec = "/bin/busybox true"
user = "unknown-service-user"
restart = "never"

[[service]]
name = "retry"
runlevel = "default"
exec = "/bin/busybox true"
tty = "/invalid"
restart = "always"

[[service]]
name = "hook"
runlevel = "default"
setup_exec = "/bin/sh /setup"
exec = "/bin/busybox true"
tty = "/invalid"
restart = "never"
socket = "unix:/run/hook.sock"

[[service]]
name = "observer"
runlevel = "default"
exec = "/bin/sh /observe"
restart = "never"
""")
    (root/"setup").write_text("echo $$ >>/run/setups\n")
    (root/"sink").write_text("""set -eu
/bin/busybox readlink /proc/$$/fd/0 >/run/pipe
/bin/busybox cat >>/run/messages
echo eof >/run/eof
""")
    (root/"worker").write_text("""set -eu
test "$LISTEN_FDS" = 1
test -S /proc/$$/fd/3
echo "worker $$"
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
/connect /run/worker.sock
wait_for started 3
$B tail -1 /run/starts >/run/current
read -r activated inherited </run/current
test "$listener" = "$inherited"
test -d "/proc/$activated"
# A bad TTY fails before spawn. One queued client must reactivate the
# failed post-setup service after backoff, without another connect.
state() { /init ps | $B grep -E "^$1 +$2 +- +default +$3 *$"; }
state direct failed 0
state badsetup failed 0
test ! -e /run/setups
wait_for state retry starting '([2-9]|[1-9][0-9]+)'
/connect /run/hook.sock
wait_for state hook failed 0
test "$($B wc -l </run/setups)" = 1
twice() { test "$($B wc -l </run/setups)" = 2; }
wait_for twice
wait_for state hook failed 0
# Remove the live writer but leave its logger configured. PID 1 must
# drop its writer, let the logger see EOF and retire both pipe ends.
pipe=$($B cat /run/pipe)
case "$pipe" in pipe:*) ;; *) exit 1 ;; esac
copies() {
    count=0
    for fd in /proc/1/fd/*; do
        if test "$($B readlink "$fd")" = "$pipe"; then count=$((count+1)); fi
    done
    test "$count" = "$1"
}
copies 2
test ! -e /run/eof
test -s /run/sink.pid
test -s /run/worker.pid
$B sed '/^name = "worker"$/,/^name = "observer"$/c\name = "observer"' /etc/init.toml >/etc/new
$B mv /etc/new /etc/init.toml
/init reload
wait_for test ! -d "/proc/$activated"
wait_for test -s /run/eof
wait_for test ! -e /run/sink.pid
test ! -e /run/worker.sock
test ! -e /run/worker.pid
$B grep -qx "worker $activated" /run/messages
/init ps >/run/after
$B grep -q '^observer .*running' /run/after
if $B grep -q '^worker ' /run/after; then exit 1; fi
copies 0
reject() {
    rc=0
    /init "$@" >/run/out 2>/run/err || rc=$?
    test "$rc" = 1 && test ! -s /run/out && test -s /run/err || exit 1
}
ctl=/run/rust-init/ctl.sock
wait_for test -S "$ctl"
for verb in start stop restart; do
    reject "$verb"
    reject "$verb" -bad
    reject "$verb" a/b
    reject "$verb" absent extra
    reject "$verb" absent
    $B grep -q 'unknown service' /run/err
    test ! -e "/run/rust-init/svc-$verb/absent"
done
$B mv "$ctl" "$ctl.saved"
for verb in start stop restart; do
    dir=/run/rust-init/svc-$verb
    $B mkdir -p "$dir/blocked"
    reject "$verb" blocked
    $B rmdir "$dir/blocked"
    /init "$verb" absent >/run/out
    $B grep -q "requested for 'absent'" /run/out
done
/connect
$B mv "$ctl.saved" "$ctl"
echo "CONTROL_CASES_OK"
echo "Logger reached EOF and PID 1 released both ends of $pipe"
echo "PID 1 restarted $old as $new, reaped both, then activated $activated on $listener"
trap - EXIT
echo WAVE_PASS
""")


stage, packages, logs = map(Path, sys.argv[1:])
for arch in ("aarch64", "x86_64"):
    with tempfile.TemporaryDirectory(dir=logs) as tmp:
        boot(Path(tmp), arch, stage/arch/"full/usr/bin", packages/("virt-"+arch),
             logs/(arch+"-restart.log"), prepare, lan=False)
