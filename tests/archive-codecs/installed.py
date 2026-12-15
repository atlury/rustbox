"""Linux integration tests for the staged Rustbox links and dispatchers."""
from pathlib import Path
import io, os, shutil, subprocess as sp, sys, tarfile, tempfile
from check import formats, legacy, payload, reference

if not __debug__:
    sys.exit("assertions required")
if sys.argv[1] == "verify":
    dirs = list(map(Path, sys.argv[2:]))
    assert dirs
    for name, fmt, plain in [
        (fmt+"."+label, fmt, data) for fmt in formats
        for label, data in [("empty", b""), ("sample", payload), ("multi", payload*80)]
    ] + [("legacy", "lz4", legacy)]:
        encoded = [(d/name).read_bytes() for d in dirs]
        assert all(reference(fmt, b, "-d") == plain for b in encoded), name
        assert len(set(encoded)) == 1, name
    print("16 external decodes per install passed, identical output across", len(dirs), "installs")
    sys.exit()
bin_dir, fixtures, out = (Path(x).resolve() for x in sys.argv[1:])
out.mkdir(exist_ok=True)
count = 0
dispatcher_path = bin_dir / "rustbox-archive"
assert dispatcher_path.is_file() and not dispatcher_path.is_symlink()
for name in ("rustbox-compress tar cpio gzip gunzip zcat xz unxz xzcat zstd unzstd zstdcat "
             "lz4 lz4c unlz4 lz4cat bzip2 bunzip2 bzcat").split():
    assert os.readlink(bin_dir / name) == dispatcher_path.name, name

def run(cmd, *args, data=b"", fail=False, cwd=".", dispatcher=False, **limits):
    global count
    group = "rustbox-archive" if cmd in ("tar", "cpio") else "rustbox-compress"
    assert (bin_dir / cmd).samefile(bin_dir / group)
    argv = [bin_dir / group, cmd] if dispatcher else [bin_dir / cmd]
    p = sp.run([*argv, *args], cwd=cwd, input=data, capture_output=True,
               timeout=180, env=dict(PATH=str(bin_dir), LC_ALL="C", **limits))
    assert p.returncode == int(fail), (argv, args, p.returncode, p.stderr[:500])
    count += 1
    return p.stdout

def archive(records):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, value in records:
            e = tarfile.TarInfo(name)
            e.size = len(value)
            tar.addfile(e, io.BytesIO(value))
    return buf.getvalue()

with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    packed = run("rustbox-archive", "gzip", "-c", data=payload)
    assert run("rustbox-compress", "zcat", data=packed) == payload
    assert run("rustbox-compress", "tar", "tf", "-", data=archive([("sample",payload)])) == b"sample\n"
    from features import exercise
    exercise(run,fixtures,out)
    for fmt, un, cat, ext in zip(formats, ["gunzip","bunzip2","unxz","unlz4","unzstd"],
                                ["zcat","bzcat","xzcat","lz4cat","zstdcat"],
                                ["gz","bz2","xz","lz4","zst"]):
        ref = (fixtures / fmt).read_bytes()
        assert run(cat, data=ref+ref) == payload*2
        assert run(fmt, "-dc", data=ref, dispatcher=True) == payload
        run(fmt, "-t", data=ref)
        run(un, "-c", data=ref[:-1], fail=True)
        for label, plain in [("empty",b""),("sample",payload),("multi",payload*80)]:
            packed = run(fmt,"-c",data=plain)
            (out / (fmt+"."+label)).write_bytes(packed)
            assert run(un,"-c",data=packed) == plain
        raw = Path("named")
        packed = Path("named."+ext)
        raw.write_bytes(payload)
        run(fmt,"-k",raw)
        assert raw.read_bytes()==payload and run(cat,packed)==payload
        run(fmt,"-k",raw,fail=True)
        raw.write_bytes(b"prior")
        old = packed.read_bytes()
        run(un, "-f", packed, fail=2 if fmt=="bzip2" else 1,
            RUSTBOX_MAX_ITEM_BYTES=str(len(payload)-1))
        assert raw.read_bytes()==b"prior" and packed.read_bytes()==old
        assert not list(Path(".").glob("named.~*"))
        assert run(cat, packed, RUSTBOX_MAX_ITEM_BYTES=str(len(payload))) == payload
        run(un,"-f",packed)
        assert raw.read_bytes()==payload
        packed.write_bytes(ref[:-1])
        raw.write_bytes(b"prior")
        run(un,"-f",packed,fail=True)
        assert raw.read_bytes()==b"prior" and packed.read_bytes()==ref[:-1]
        assert not list(Path(".").glob("named.~*"))
        packed.unlink()
        raw.unlink()
        print(fmt,"passed",flush=True)
    assert run("xzcat",data=(fixtures/"sha").read_bytes())==payload
    damaged = bytearray((fixtures/"gzip").read_bytes())
    damaged[-8] ^= 1
    run("gzip", "-t", data=damaged, fail=True)
    assert run("lz4cat",data=(fixtures/"linked").read_bytes())==payload*6
    assert run("lz4cat",data=(fixtures/"legacy").read_bytes())==legacy
    run("lz4cat", data=(fixtures/"legacy").read_bytes(), RUSTBOX_MAX_EXPANSION_RATIO="2", fail=True)
    for size in (1<<20, (1<<20)+1):
        packed = run("gzip", "-c", data=bytes(size))
        assert 100*len(packed) < size
        denied = size > 1<<20
        assert run("zcat", data=packed, fail=denied) == (b"" if denied else bytes(size))
    # A limit failure before the first flush publishes nothing. After a
    # successful flush only complete accepted chunks may appear. A decoder
    # read can cross a member boundary and holds at most 16 KiB.
    buf = bytes(range(256)) * 8192
    tail = b"after the boundary" * 2048
    stream = run("gzip", "-c", data=buf) + run("gzip", "-c", data=tail)
    limit = str(len(buf) + len(tail))
    assert run("gunzip", "-c", data=stream, fail=True, RUSTBOX_MAX_ITEM_BYTES=str(len(buf))) == b""
    assert run("gunzip", "-c", data=stream, RUSTBOX_MAX_ITEM_BYTES=limit) == buf + tail
    sent = run("gunzip", "-c", data=stream*2, fail=True, RUSTBOX_MAX_ITEM_BYTES=limit)
    assert int(limit) - 16384 < len(sent) and (buf + tail).startswith(sent), len(sent)
    packed = run("lz4","-l","-c1","stdin","stdout",data=legacy)
    (out/"legacy").write_bytes(packed)
    assert run("lz4","-dc",data=packed)==legacy
    Path("tree").mkdir()
    long = "n"*148
    Path("tree",long).write_bytes(payload)
    Path("tree/run").write_bytes(b"ok")
    Path("tree/run").chmod(0o755)
    records = []
    Path("after").write_bytes(b"end")
    for n in [0, 1, 3, 4, 511, 512, 513, 8191]:
        Path("x").write_bytes(bytes(n))
        t = run("tar","-cf","-","x","after")
        c = run("cpio","-o","-H","newc",data=b"x\nafter\n")
        records.append("%d %d %d\n" % (n, t.index(b"after\0"), c.index(b"after\0")))
    (out/"records").write_text("".join(records))
    t = run("tar", "-cf", "-", "--owner=5", "--group=6", "--mtime=@0", "tree/run")
    assert run("tar","-tvf","-",data=t).split() == [
        b"-rwxr-xr-x", b"5/6", b"2", b"1970-01-01", b"00:00", b"tree/run"]
    run("tar", "-tf", "-", "tree/run", "missing", data=t, fail=True)
    run("tar", "-cf", "-", "-C", "tree", "-C", ".", "run", fail=True)
    Path("-").write_bytes(b"dash")
    dash = run("cpio","-o","-H","newc",data=b"-\n")
    assert run("cpio","-i","--to-stdout",data=dash)==b"dash"
    os.link("tree/run", "tree/also")
    os.symlink("run","tree/link")
    for form in ["gnu","pax"]:
        tar = run("tar","--format="+form,"-cf","-","tree")
        assert sp.check_output(["tar","-xOf","-","tree/"+long],input=tar)==payload
        assert run("tar","-xOf","-","tree/"+long,data=tar)==payload
        Path(form).mkdir()
        run("tar","xf","-","-C",form,"--strip-components=1",data=tar,dispatcher=True)
        assert Path(form,"run").samefile(Path(form,"also"))
        assert os.readlink(Path(form,"link"))=="run"
        assert Path(form,"run").stat().st_mode&0o777==0o755
    for ext in ["gz","bz2","xz","lz4","zst"]:
        name = "tree.tar."+ext
        run("tar","-caf",name,"-C","tree",".")
        assert run("tar","tf",name).splitlines()==[b"./",b"./also",b"./link",b"./"+long.encode(),b"./run"]
        assert run("tar","xOf",name,"./"+long)==payload
        run("tar","tf","-",data=Path(name).read_bytes()[:-1],fail=True)
    for fmt in ["gnu","pax","ustar"]:
        assert run("tar","-tf","-",data=(fixtures/fmt).read_bytes()).splitlines()==(fixtures/(fmt+".names")).read_bytes().split(b"\0")[:-1]
    Path("saved").write_bytes(b"original")
    run("tar","-cf","saved","missing",fail=True)
    for name in ("saved/", "saved/."):
        run("tar","-xf","-",data=archive([(name,b"new")]),fail=True)
        assert Path("saved").read_bytes()==b"original"
    assert Path("saved").read_bytes()==b"original"
    run("tar","-xf","-",data=archive([("saved",payload)])[:600],fail=True)
    assert Path("saved").read_bytes()==b"original"
    Path("destination").mkdir()
    os.symlink(".", "destination/link")
    for p in ("../outside","/absolute","link/over"):
        run("tar","-xf","-","-C","destination",data=archive([(p,b"no")]),fail=True)
    assert not Path("outside").exists() and not Path("destination/over").exists()
    print("tar passed",flush=True)
    raw=b"path-\xff"
    with open(raw,"wb") as f:
        f.write(payload)
    names=[raw,b"tree",b"tree/run",b"tree/also",b"tree/link"]
    def make_newc():
        return run("cpio","-o","-H","newc","-0","--reproducible",data=b"\0".join(names)+b"\0")
    c = make_newc()
    assert c==make_newc() and len(c)%512==0
    assert run("cpio","-it",data=c,dispatcher=True).splitlines()==names
    assert run("cpio","-t",data=(fixtures/"old-newc").read_bytes())==b"raw-\xff\nafter\n"
    run("cpio","-t",data=c[:120],fail=True)
    def check_tree(root):
        assert Path(root,"tree/run").samefile(Path(root,"tree/also"))
        assert Path(root,"tree/run").read_bytes()==b"ok" and os.readlink(Path(root,"tree/link"))=="run"
        with open(os.fsencode(root)+b"/"+raw,"rb") as f:
            assert f.read()==payload
    Path("unpack").mkdir()
    run("cpio","-id",data=c,cwd="unpack")
    check_tree("unpack")
    if shutil.which("cpio"):
        Path("native").mkdir()
        sp.run(["cpio","-id","--quiet"],input=c,cwd="native",check=True)
        check_tree("native")
        for form in ["newc","crc"]:
            g=sp.check_output(["cpio","-o","--quiet","-H",form,"-0"],input=b"\0".join(names)+b"\0")
            Path(form).mkdir()
            run("cpio","-id",data=g,cwd=form)
            check_tree(form)
    print("cpio passed",flush=True)
    gmp=fixtures/"gmp.tar.xz"
    if gmp.exists():
        expected=sp.check_output(["tar","tf",gmp])
        assert run("tar","tf",gmp)==expected
        Path("gmp").mkdir()
        run("tar","xf",gmp,"-C","gmp")
        assert Path("gmp/gmp-6.3.0/configure").read_bytes()==sp.check_output(["tar","xOf",gmp,"gmp-6.3.0/configure"])
        print("GMP members",len(expected.splitlines()))
    print(count,"installed command checks passed")
