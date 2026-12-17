"""Probe readiness as PID 1 in offline Linux guests with real pipes and datagrams."""
from pathlib import Path
import os, shutil, subprocess, sys, tempfile
sys.path.insert(0, "tests/rootfs")
from nine import boot, fixture

if sys.platform == "darwin":
    os.environ["DYLD_LIBRARY_PATH"] = subprocess.check_output(["rustc","--print","sysroot"],text=True).strip()+"/lib"


def prepare(root, arch, binaries, packages):
    fixture(packages, root, arch)
    shutil.copy(binaries/"rust-init", root/"init")
    subprocess.run(["rustc","-","--target",arch+"-unknown-linux-musl","-C","linker=rust-lld",
                    "-C","strip=symbols","-o",root/"notify"],check=True,input=br'''
use std::{env, fs, os::unix::net::UnixDatagram, path::Path, thread, time::Duration};
fn main() {
    if let Some(name) = env::args().nth(1) {
        use std::io::{Write, stdout};
        let mut out = stdout().lock();
        out.write_all(b"x").unwrap();
        out.flush().unwrap();
        thread::sleep(Duration::from_millis(500));
        let mut bytes = vec![b'x'; if name == "last" { 4095 } else { 4096 }];
        *bytes.last_mut().unwrap() = b'\n';
        assert_eq!(out.write(&bytes).unwrap(), bytes.len());
        fs::write(format!("/run/{name}"), b"done").unwrap();
        return thread::sleep(Duration::from_secs(60));
    }
    let sock = UnixDatagram::unbound().unwrap();
    sock.connect(env::var_os("NOTIFY_SOCKET").unwrap()).unwrap();
    sock.send(b"MAINPID=1\nREADY=1").unwrap();
    fs::write("/run/sent", b"1").unwrap();
    while !Path::new("/run/allow").exists() { thread::sleep(Duration::from_millis(20)); }
    sock.send(format!("MAINPID={}\nREADY=1", std::process::id()).as_bytes()).unwrap();
    sock.send(b"READY=1").unwrap();
    thread::sleep(Duration::from_secs(60));
}
''')
    (root/"etc/init.toml").write_text("""
[[service]]
name = "observer"
runlevel = "boot"
exec = "/bin/sh /observe"
restart = "never"

[[service]]
name = "sender"
runlevel = "default"
exec = "/notify"
notify = true
restart = "never"

[[service]]
name = "job"
runlevel = "default"
exec = "/bin/sh /job"
notification_fd = 4
oneshot = true
oneshot_timeout = "2s"
restart = "never"
""" + "".join(f"""
[[service]]
name = "{name}"
runlevel = "default"
exec = "/bin/sh /pipe {name}"
notification_fd = 4
restart = "never"
""" for name in ("last", "past")))
    # Force a short initial read, then a single write ending at 4096 or 4097.
    (root/"pipe").write_text('exec /notify "$1" >&4 2>/dev/console\n')
    (root/"job").write_text("set -e\necho ready >&4\necho $$ >/run/job\nexec /bin/busybox sleep 60\n")
    (root/"observe").write_text(r"""
set -eu
exec >/dev/console 2>&1
B=/bin/busybox
trap 'echo WAVE_FAIL' EXIT
for i in $($B seq 1 100); do
    test ! -s /run/sent || break
    $B sleep .05
done
test -s /run/sent
$B sleep .3
/init ps >/run/before
$B grep '^sender .*starting' /run/before
: >/run/allow
$B sleep 4
/init ps >/run/after
$B cat /run/after
$B grep -q '^sender .*running' /run/after
$B grep -q '^job .*failed' /run/after
$B grep -q '^last .*running' /run/after
$B grep -q '^past .*starting' /run/after
test -s /run/last
test -s /run/past
test -s /run/job
test ! -e "/proc/$($B cat /run/job)"
trap - EXIT
echo WAVE_PASS
""")


stage, packages, logs = map(Path, sys.argv[1:])
for arch in ("aarch64","x86_64"):
    log = logs/(arch+"-notify.log")
    with tempfile.TemporaryDirectory(dir=logs) as tmp:
        boot(Path(tmp),arch,stage/arch/"full/usr/bin",packages/("virt-"+arch),
             log,prepare,lan=False)
    trace = log.read_text()
    if (trace.count("Service 'sender' is ready (notify)") != 1 or
            "4096 bytes without newline" not in trace or "timed out" not in trace):
        raise SystemExit(trace[-1200:])
