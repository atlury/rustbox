"""Linux integration checks. Pass staged usr/bin. Stdout feeds ArchiveLinks.lean."""
from pathlib import Path
import gzip, os, shutil, subprocess as sp, sys, tempfile, time

if not __debug__:
    sys.exit("assertions required")
binary = Path(sys.argv[1]).resolve()
env = dict(PATH=str(binary), LC_ALL="C", TZ="UTC")
checks = 0

def run(*args, data=b"", cwd=".", status=0, stderr=b""):
    global checks
    p = sp.run(args, env=env, cwd=cwd, input=data, capture_output=True, timeout=30)
    assert p.returncode == status, (args, p.returncode, p.stderr)
    if stderr is not None:
        assert p.stderr == stderr, (args, p.stderr)
    checks += 1
    return p.stdout

def member(name, data=b""):
    # An independent newc writer. Reuse the inode in every segment on purpose.
    fields = [7, 0o100644, 0, 0, 2, 0, len(data), 0, 0, 0, 0, len(name)+1, 0]
    header = b"070701" + b"".join(b"%08x" % n for n in fields) + name + b"\0"
    return header + bytes(-len(header)%4) + data + bytes(-len(data)%4)

def pair(a, b, payload, first):
    parts = [member(a, payload if first else b""), member(b, b"" if first else payload)]
    return b"".join(parts) + member(b"TRAILER!!!") + bytes(16)

with tempfile.TemporaryDirectory() as root:
    os.chdir(root)
    for first in (True, False):
        archive = pair(b"a", b"b", b"one", first) + pair(b"c", b"d", b"two", not first)
        assert run("cpio", "-t", data=archive) == b"a\nb\nc\nd\n"
        for mask in range(1,16):
            names = [c for i,c in enumerate("abcd") if mask & (1<<i)]
            with tempfile.TemporaryDirectory(dir=root) as out:
                run("cpio", "-id", *names, data=archive, cwd=out)
                files = [Path(out, c) for c in "abcd"]
                assert sorted(os.listdir(out)) == names
                state = [p.read_text() if p.exists() else "-" for p in files]
                for i, f in enumerate(files):
                    for j, g in enumerate(files[:i]):
                        if f.exists() and g.exists():
                            assert f.samefile(g) == (i//2 == j//2)
                print(int(first), mask, *state)
        run("cpio", "-t", data=archive[:-40], status=1, stderr=None)
        for name in "ab":
            assert run("cpio", "-i", "--to-stdout", name, data=archive) == b"one"
    with tempfile.TemporaryDirectory(dir=root) as out:
        joined = pair(b"a", b"b", b"one", True) + pair(b"a", b"c", b"two", False)
        run("cpio", "-idu", data=joined, cwd=out)
        assert Path(out, "b").read_bytes() == b"one"
        assert Path(out, "a").samefile(Path(out, "c"))
        assert Path(out, "a").read_bytes() == b"two"
    Path("tree").mkdir()
    a, b = Path("tree/a"), Path("tree/b")
    a.write_bytes(b"content")
    os.link(a, b)
    os.symlink("a", "tree/link")
    newc = run("cpio", "-oHnewc", data=b"tree/a\ntree/b\n")
    for name in ("tree/a", "tree/b"):
        with tempfile.TemporaryDirectory(dir=root) as out:
            if shutil.which("cpio"):
                sp.run(["cpio", "--quiet", "-id", name], input=newc, cwd=out, check=True)
                assert Path(out, name).read_bytes() == b"content"
    absolute = run("cpio", "-oHnewc", data=os.fsencode(a.absolute())+b"\n")
    assert run("cpio", "-i", "--to-stdout", data=absolute) == b"content"
    Path("pass").mkdir()
    for flags in ("-pd", "-pdu"):
        run("cpio", "--quiet", flags, "pass", data=b"tree/a\ntree/b\ntree/link\n")
        assert Path("pass/tree/a").samefile("pass/tree/b")
        assert Path("pass/tree/link").read_bytes() == b"content"
    archive = run("tar", "-cf", "-", "tree/")
    assert run("tar", "tf", "-", data=archive).splitlines() == [b"tree/",b"tree/a",b"tree/b",b"tree/link"]
    assert run("tar", "-xOf", "-", "tree/a", data=archive) == b"content"
    Path("out/tree").mkdir(parents=True)
    Path("sentinel").write_text("prior")
    os.symlink("../../sentinel", "out/tree/a")
    for attempt in range(2):
        run("tar", "-xf", "-", "-C", "out", data=archive)
        assert Path("out/tree/a").samefile("out/tree/b")
        assert os.readlink("out/tree/link") == "a"
        assert Path("sentinel").read_text() == "prior"
    run("tar", "-xkf", "-", "-C", "out", data=archive, status=1, stderr=None)
    os.symlink(Path("tree").resolve(), "alias")
    link = run("tar", "-cf", "-", "alias/")
    assert run("tar", "tf", "-", data=link) == b"alias\n"
    run("tar", "cf", "-", "tree/a/", status=1, stderr=None)
    with open("sparse", "wb") as f:
        f.seek(1 << 20)
        f.write(b"end")
    sample = sp.check_output(["tar", "--format=posix", "--sparse", "-cf", "-", "sparse"])
    assert run("tar", "xOf", "-", data=sample) == Path("sparse").read_bytes()
    for mode in (0o1755, 0o2755):
        Path("mode").touch()
        Path("mode").chmod(mode)
        run("tar", "xpf", "-", "-C", "out", data=run("tar", "cf", "-", "mode"))
        assert Path("out/mode").stat().st_mode & 0o7777 == mode
    packed = [run("lz4", "-c", data=d) for d in (b"one",b"two")]
    for n, raw in zip(("a.lz4","b.lz4"), packed):
        Path(n).write_bytes(raw)
    assert run("lz4cat", "a.lz4", "b.lz4") == b"onetwo"
    run("lz4", "-t", "a.lz4", "b.lz4")
    for cmd in (("unlz4", "-f"), ("lz4", "-dmf")):
        run(*cmd, "a.lz4", "b.lz4")
        assert [Path(x).read_bytes() for x in "ab"] == [b"one", b"two"]
        assert [Path(x+".lz4").read_bytes() for x in "ab"] == packed
    Path("a.lz4.lz4").write_bytes(packed[1])
    run("unlz4", "-f", "a.lz4.lz4", "a.lz4", status=1, stderr=None)
    assert Path("a.lz4").read_bytes() == packed[0]
    frames = [run("lz4c","-l","-c1","stdin","stdout",data=b"kbuild"),
              run("lz4","-l","-12","--favor-decSpeed","stdin","stdout",data=b"abc"*4096)]
    assert run("lz4cat",data=b"".join(frames)) == b"kbuild"+b"abc"*4096
    hidden = gzip.compress(b"hidden")
    Path("tree/.tgz").write_bytes(hidden)
    run("gunzip", "tree/.tgz", status=2, stderr=None)
    assert Path("tree/.tgz").read_bytes() == hidden and not Path("tree/.tar").exists()
    run("cp", "/dev/null", "empty")
    run("install", "-m644", "/dev/null", "placeholder")
    assert Path("empty").stat().st_size == Path("placeholder").stat().st_size == 0
    run("dd", "if=/dev/urandom", "of=noise", "bs=8","count=1",stderr=None)
    assert Path("noise").stat().st_size == 8
    assert run("tee", "/dev/stderr", data=b"ok",stderr=b"ok") == b"ok"
    assert run("m4","--debugfile=/dev/stderr",data=b"ok") == b"ok"
    if os.geteuid()==0:
        run("install","-o","65534","-g","65534","tree/a","owned")
        st = Path("owned").stat()
        assert (st.st_uid,st.st_gid,st.st_mode & 0o777)==(65534,65534,0o755)
        run("chown","0","owned")
        run("chgrp","0","owned")
        assert Path("owned").stat().st_uid == Path("owned").stat().st_gid == 0
    midnight = int(time.time())//86400*86400
    for n, offset in [("old",-1),("today",1)]:
        Path(n).touch()
        os.utime(n, (midnight+offset,)*2)
    assert run("find","old","today","-daystart","-mtime","+0") == b"old\n"
    assert run("find","/","-maxdepth","1","-name","dev") == b"/dev\n"
    os.symlink("../tree/a", "out/source")
    run("ln","-L","out/source","copy")
    assert a.samefile("copy")
    assert run("/bin/bash","-c",'comm <(echo a) <(echo a)') == b"\t\ta\n"
    for name, data in zip("xyz",[b"1\n4\n",b"2\n5\n",b"3\n6\n"]):
        Path(name).write_bytes(data)
    assert run("sort","-m","x","y") == b"1\n2\n4\n5\n"
    run("sort","--merge","--output=x","x","y","z")
    assert Path("x").read_bytes()==b"1\n2\n3\n4\n5\n6\n"
    data = b"b\na\n"*4096
    Path("x").write_bytes(data)
    run("sort","-S512b","-o","x","x")
    expected=b"a\n"*4096+b"b\n"*4096
    assert Path("x").read_bytes()==expected
    run("sort","-o","x","missing",status=2,stderr=None)
    assert Path("x").read_bytes()==expected
    assert not list(Path().glob(".rustbox-*"))
    assert run("file","-b","tree/link").startswith(b"symbolic link")
    assert run("file","-b","tree").strip()==b"directory"
print(checks,"functional checks passed",file=sys.stderr)
