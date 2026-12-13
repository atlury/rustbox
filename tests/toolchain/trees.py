"""Check actual trees and exit status after every patch application."""
import fcntl
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time

rb = Path(sys.argv[1]).resolve()
gnu = Path("/usr/bin")
trace = Path(sys.argv[2]).resolve()
os.environ.update(LC_ALL="C", TZ="UTC")
count = 0

def run(root, *args, data=b"", cwd=None, expected=0):
    global count
    count += 1
    p = sp.run([root / args[0], *args[1:]], input=data, cwd=cwd, capture_output=True, timeout=30)
    assert p.returncode == expected, (root, args, p.returncode, p.stderr)
    return p.stdout

def snapshot(root, identity=False):
    root = Path(root)
    return {str(p.relative_to(root)): (p.read_bytes(), p.stat().st_mode, p.stat().st_ino if identity else 0)
            for p in root.rglob("*") if p.is_file()}

with tempfile.TemporaryDirectory() as work, trace.open("w") as log:
    os.chdir(work)
    for base in ["a", "b"]:
        Path(base, "lib").mkdir(parents=True)
        Path(base, "same").write_bytes(b"same\n")
    Path("a/lib/file name").write_bytes(b"-- first\nsecond\nend")
    Path("b/lib/file name").write_bytes(b"++ after\nSECOND\nend")
    Path("a/lib/file name").chmod(0o755)
    Path("b/lib/file name").chmod(0o755)
    Path("a/remove").write_bytes(b"remove")
    Path("b/lib/new").write_bytes(b"new\n")
    Path("a/z").write_bytes(b"x\n")
    Path("b/z").write_bytes(b"y\n")
    for opt in ["-r", "-rq", "-qr", "-qrN"]:
        expected = run(gnu, "diff", opt, "a", "b", expected=1)
        assert run(rb, "diff", opt, "a", "b", expected=1) == expected, opt
    for source in [rb, gnu]:
        patch = run(source, "diff", "-ruN", "a", "b", expected=1)
        for dest in [rb, gnu]:
            shutil.copytree("a", "tree")
            saved = snapshot("tree", True)
            run(dest, "patch", "-s", "-p1", "--dry-run", data=patch, cwd="tree")
            assert snapshot("tree", True) == saved
            run(dest, "patch", "-s", "-p1", data=patch, cwd="tree")
            assert snapshot("tree") == snapshot("b")
            run(rb, "diff", "-rq", "tree", "b")
            run(dest, "patch", "-s", "-R", "-p1", data=patch, cwd="tree")
            assert snapshot("tree") == snapshot("a")
            shutil.rmtree("tree")
    # Check every subset of replace, create and delete including late failures.
    changes = [
        b"--- a/z\n+++ b/z\n@@ -1 +1 @@\n-x\n+y\n",
        b"--- /dev/null\n+++ b/lib/new\n@@ -0,0 +1 @@\n+new\n",
        b"--- a/remove\n+++ /dev/null\n@@ -1 +0,0 @@\n-remove\n\\ No newline at end of file\n",
    ]
    bad = b"--- a/same\n+++ b/same\n@@ -1 +1 @@\n-absent\n+wrong\n"
    for mask in range(1, 8):
        series = b"".join(p for i,p in enumerate(changes) if mask & (1 << i))
        for mode in ["apply", "dry", "bad"]:
            shutil.copytree("a", "tree")
            saved = snapshot("tree", True)
            run(rb, "patch", "-p1", *(["--dry-run"] if mode == "dry" else []), cwd="tree",
                data=series + (bad if mode == "bad" else b""), expected=int(mode == "bad"))
            if mode != "apply":
                assert snapshot("tree", True) == saved
            flags = [Path("tree/z").read_bytes() == b"y\n", Path("tree/lib/new").exists(), not Path("tree/remove").exists()]
            print(mask, mode, sum(int(x) << i for i,x in enumerate(flags)), file=log)
            shutil.rmtree("tree")
    shutil.copytree("a", "tree")
    Path("tree/link").symlink_to("../b")
    Path("tree/tofile").symlink_to("../b/z")
    saved = snapshot(".", True)
    for tail in [changes[0], b"trailing junk\n", changes[1][:-7],
                 changes[1].replace(b"lib/new", b"../outside"),
                 changes[1].replace(b"lib/new", b"link/outside"),
                 changes[1].replace(b"lib/new", b"tofile"),
                 changes[1].replace(b"lib/new", b"same"),
                 changes[1].replace(b"lib/new", b"lib//new")]:
        run(rb, "patch", "-p1", data=changes[0]+tail, cwd="tree", expected=2)
        assert snapshot(".", True) == saved
    # Interrupt before publication while another writer holds the parent lock.
    argv = [rb/"patch", "-s", "-p1"]
    fd = os.open("tree", os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        p = sp.Popen(argv, cwd="tree", stdin=sp.PIPE)
        p.stdin.write(changes[0])
        p.stdin.close()
        time.sleep(.08)
        assert p.poll() is None
        p.terminate()
        assert p.wait(timeout=5) < 0
        assert snapshot(".", True) == saved
    finally:
        os.close(fd)
    # Exactly one concurrent patch can consume the original line.
    writers = [sp.Popen(argv, cwd="tree", stdin=sp.PIPE, stderr=sp.PIPE) for _ in range(4)]
    for p in writers:
        p.stdin.write(changes[0])
        p.stdin.close()
    assert sorted(p.wait(timeout=10) for p in writers) == [0,1,1,1]
    assert Path("tree/z").read_bytes() == b"y\n" and not list(Path("tree").rglob(".rustbox-*"))
    print(count, "tree commands passed plus four competing writers and an interrupted waiter")
