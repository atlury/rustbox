"""Installed Linux command checks. Run with Python assertions enabled."""
import fcntl
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time

bin = Path(sys.argv[1]).resolve()
trace = Path(sys.argv[2]).resolve()
os.environ.update(LC_ALL="C", SHELL="/bin/sh")
calls = 0

def run(*cmd, **kwargs):
    global calls
    calls += 1
    p = sp.run(cmd, capture_output=True, timeout=20, **kwargs)
    assert p.returncode >= 0, (cmd, p)
    return p.returncode, p.stdout

def compare(name, *args, **kwargs):
    ref = run("/usr/bin/" + name, *args, **kwargs)
    for prefix in [(bin/name,), (bin/"rustbox-env", name)]:
        got = run(*prefix, *args, **kwargs)
        assert got == ref, (name, args, got, ref)
    return ref

with tempfile.TemporaryDirectory() as wd, trace.open("w") as log:
    os.chdir(wd)
    dirs = ["a", "b", "c"]
    for d in dirs:
        Path(d).mkdir()
    env = dict(os.environ, PATH="a:b:c")
    for mask in range(8):
        for i, d in enumerate(dirs):
            p = Path(d, "pick")
            p.touch()
            p.chmod(0o755 if mask & (1 << i) else 0o644)
        for flag in ["", "-a", "-s", "-as"]:
            args = [flag, "pick"] if flag else ["pick"]
            code, out = compare("which", *args, env=env)
            code, out = run(bin/"which", *args, env=env)
            print("which", mask, flag or "first", code, out.replace(b"/pick\n", b"").decode() or "-", file=log)
    Path("a/link").symlink_to("../b/pick")
    Path("a/dir").mkdir()
    Path("a/broken").symlink_to("missing")
    Path("pick").touch(mode=0o755)
    Path("a/-name").touch(mode=0o755)
    Path("a/odd\udcff").touch(mode=0o755)
    for args in [[], ["dir"], ["broken"], ["link"], ["--", "-name"], ["odd\udcff"],
                 ["b/pick"], ["pick", "absent", "pick"], ["-a", "./pick"]]:
        compare("which", *args, env=env)
    for path in (":a:b", "a::b", "a:a:b", "a:b:", "b/:./a"):
        compare("which", "-a", "pick", env=dict(env, PATH=path))

    f = bin/"flock"
    lock = Path("lock")
    lock.write_bytes(b"keep")
    with lock.open("r+") as held:
        for mode, flag in [(fcntl.LOCK_UN, "none"), (fcntl.LOCK_SH, "shared"), (fcntl.LOCK_EX, "exclusive")]:
            fcntl.flock(held, mode)
            for want in ["-s", "-x"]:
                for wait in ["-n", "-w0"]:
                    code, out = compare("flock", want, wait, "-E", "43", lock, "printf", "ran")
                    code, out = run(f, want, wait, "-E", "43", lock, "printf", "ran")
                    print("lock", flag, want, wait, code, out.decode() or "-", file=log)
        start = time.monotonic()
        assert run(f, "-w", ".08", "-E", "43", lock, "false") == (43, b"")
        assert .06 <= time.monotonic() - start < 5
        p = sp.Popen([f, "-w", "5", lock, "true"])
        time.sleep(.08)
        assert p.poll() is None
        fcntl.flock(held, fcntl.LOCK_UN)
        assert p.wait(timeout=8) == 0
        fd = held.fileno()
        for flag, result in [("-x", 1), ("-u", 0)]:
            assert run(f, flag, str(fd), pass_fds=(fd,))[0] == 0
            assert run("/usr/bin/flock", "-n", lock, "true")[0] == result
    for cmd in [(lock, "-c", "exit 37"), ("-F", lock, "sh", "-c", "exit 27"),
                ("-o", lock, "-c", "printf yes"), ("-s", "a", "true"),
                (lock, "sh", "-c", "exit 127"), ("-x", "-s", lock, "true"),
                ("-E", "256", lock, "true"), ("-F", "-o", lock, "true"),
                ("-w", "bad", lock, "true"), ("555",), (lock, "-c"), (lock, "/no/such/tool")]:
        compare("flock", *cmd)
    for opts, inherits in [([], True), (["-F"], True), (["-o"], False)]:
        code = 'import os,sys;print(any(os.path.exists(p:="/proc/self/fd/"+n) and os.path.samefile(p,"lock") for n in os.listdir("/proc/self/fd")))'
        assert run(f, *opts, lock, sys.executable, "-c", code) == (0, f"{inherits}\n".encode())
    for start, code in [(4, 1), (5, 0)]:
        assert run(f, "--start", "2", "--length", "3", lock, f, "--fcntl", "--start", str(start),
                   "-n", lock, "true")[0] == code
    assert lock.read_bytes() == b"keep"

    def deps(path):
        def normalized(p):
            rc, out = run(p, path)
            return rc, re.sub(rb"\(0x[0-9a-f]+\)", b"()", out)
        assert normalized(bin/"ldd") == normalized("/usr/bin/ldd"), path

    for path in ["/bin/sh", "/usr/bin/make", bin/"rustbox-env", lock]:
        deps(path)
    Path("lib.c").write_text("int get(void){return 2;}")
    Path("main.c").write_text('#include <stdio.h>\nextern int get(void);int main(void){fclose(fopen("executed","w"));return get();}')
    assert run("cc", "-shared", "-fPIC", "lib.c", "-o", "libcase.so")[0] == 0
    assert run("cc", "main.c", "-L.", "-lcase", "-Wl,-rpath,$ORIGIN", "-o", "consumer")[0] == 0
    deps("consumer")
    assert b"libcase.so => " in run(bin/"ldd", "consumer")[1]
    assert not Path("executed").exists()
    Path("Makefile").write_text("""all: a1 a2 a3 a4 a5 a6 a7 a8
a1 a2 a3 a4 a5 a6 a7 a8:
	@flock build.lock -c 'mkdir critical && which ldd >>done && rmdir critical'
""")
    rc, out = run("make", "-j4", env=dict(os.environ, PATH=str(bin)+":/bin:/usr/bin"))
    assert rc == 0 and Path("done").read_text().splitlines() == [str(bin/"ldd")] * 8, (rc, out)
    print(calls, "helper commands passed including Make -j4, native loader and inherited locks")
