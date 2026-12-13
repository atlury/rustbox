"""Compare the installed ar and sed with GNU tools in a fresh Linux directory."""
import os, subprocess as sp, sys, tempfile
from pathlib import Path

if not __debug__:
    sys.exit("assertions required")
bin = Path(sys.argv[1]).resolve()
calls = 0

def run(tool, *args, data=b"", ref=False, **options):
    global calls
    calls += 1
    return sp.run([tool, *args], input=data, timeout=10, stderr=sp.PIPE,
                  env={"PATH": "/usr/bin:/bin" if ref else str(bin), "LC_ALL":"C"}, **options)

def compare(*args, data=b""):
    a, b = [run("sed", *args, data=data, ref=ref, stdout=sp.PIPE) for ref in (True, False)]
    assert a.returncode == b.returncode == 0 and a.stdout == b.stdout and a.stderr == b.stderr, args

with tempfile.TemporaryDirectory() as d:
    os.chdir(d)
    Path("po").mkdir()
    Path("po/POTFILES").write_bytes(b"a.c \\\n b.c\n")
    Path("po/Makevars").write_bytes(b"DOMAIN = example\n")
    Path("po/Makefile.in").write_bytes(b"POTFILES = \\\n# Makevars\n@POFILES@\n")
    compare("-e","/^POTFILES =/r po/POTFILES","-e","/^# Makevars/r po/Makevars",
            "-e","s|@POFILES@|test.po|g","po/Makefile.in")
    for content in (b"", b"text", b"abc\n", bytes(range(256))*400):
        Path("a b").write_bytes(content)
        for script in ("1r a b","1,2r a b","/two/!r a b","$r a b","r missing"):
            compare("-e",script, data=b"one\ntwo\nthree\n")
        compare("-n","-e","r a b","-e","r po/Makevars","-e","d",data=b"1\n2\n")
        compare("-e","r a b","-e","q", data=b"q\n")
    Path("script").write_text("r a b\n")
    target = Path("target")
    target.write_text("keep\n")
    for args in (("r a b","target"), ("-f","script","target"), ("-i","r a b","target"), ("w saved","target")):
        p = run("sed", *args, stdout=sp.PIPE)
        assert p.returncode and not p.stdout and not Path("saved").exists() and target.read_bytes()==b"keep\n"
    with target.open("ab") as out:
        p = run("sed","-e","r target",data=b"in\n",stdout=out)
        assert p.returncode != 0
    for version in (1,2):
        sp.run(["cc","-x","c","-c","-o","member.o","-"],check=True,
               input=f"int f(void){{return {version};}}".encode())
        os.utime("member.o", (10-version,10-version))
        for ref, name in ((True, "ref.a"), (False, "box.a")):
            p = run("ar","cru",name,"member.o",ref=ref)
            assert p.returncode == 0, p.stderr
            assert sp.check_output(["ar","p",name,"member.o"]) == Path("member.o").read_bytes()
        assert Path("ref.a").read_bytes()==Path("box.a").read_bytes()
    previous = Path("box.a").read_bytes()
    for flags in ("cruD","tu","mu"):
        p = run("ar",flags,"box.a","member.o")
        assert p.returncode and Path("box.a").read_bytes()==previous
print(calls,"tool invocations passed")
