"""Run with Python 3 on Linux, passing the staged Rustbox bin directory."""
from pathlib import Path
from collections import Counter
import os, struct, subprocess as sp, sys, tempfile

if not __debug__:
    sys.exit("build-tools requires Python assertions enabled")

rb = Path(sys.argv[1]).resolve()
gnu = Path("/usr/bin")
env = dict(PATH="/usr/bin:/bin", LC_ALL="C")
passed = Counter()
failed = []

def run(root, args, data=b""):
    p = sp.run([root / args[0], *args[1:]], env=env, input=data, capture_output=True, timeout=10)
    return p.returncode, p.stdout, bool(p.stderr)

def check(name, got, want, case):
    if got == want:
        passed[name] += 1
    else:
        failed.append((name, case, repr(got)[:180], repr(want)[:180]))

def compare(args, data=b"", unordered=False):
    def result(root):
        rc, output, err = run(root, args, data)
        return rc, sorted(output.splitlines()) if unordered else output, err
    check(args[0], result(rb), result(gnu), (args, data[:44]))

for tool in "find xargs diff cmp sdiff diff3 patch".split():
    assert not (gnu/tool).samefile(rb/tool)
    assert b"GNU" in sp.check_output([gnu/tool,"--version"])

with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    Path("tree/sub").mkdir(parents=True)
    for f, data in [("a.c",b"hello\n"), ("sub/a b",b""), (".dot",b"x"), ("d.H",b"abc")]:
        Path("tree",f).write_bytes(data)
    Path("tree/link").symlink_to("a.c")
    Path("dirlink").symlink_to("tree")
    Path("tree/dangling").symlink_to("missing")
    for opts in ["", "-name *.c", "-iname *.h", "-path */sub/*", "-type l",
                 "-xtype f", "-name sub -prune -o -print", "-type f -print0",
                 "-mindepth 1 -maxdepth 1", "-empty", "-readable", "-writable",
                 "-size +0c", "-perm -400", "-samefile tree/a.c",
                 "-regex .*\\.c", "-links +1", "-type f -exec echo {} ;",
                 "-type f -exec echo {} +", "-type f -execdir echo {} ;",
                 "-type f -exec false {} +", "-type f -exec false {} ;",
                 "-type f -printf %P:%s:%m:%n:%u:%g\\n", "-printf %p:%y:%l:%Y\\n",
                 "-depth -print", "-print -quit", "( -name *.c -o -name *.H ) -print"]:
        compare(["find","tree",*opts.split()])
    for level in range(4):
        for args in [["-type","f","-o","-type","d"], ["-size","+0c","-name","*.c"],
                     ["-name","sub","-prune","-o","-printf","%u:%g:%p\\n"],
                     ["-nouser","-o","-nogroup"]]:
            compare(["find",f"-O{level}","tree",*args])
    compare(["find","-L","tree","-type","f"])
    compare(["find","missing"])
    compare(["find","-files0-from","-","-print0"],b"tree/a.c\0tree/sub\0")
    out = run(rb,["find","tree","-type","f","-fprint0","names"])
    check("find",out,(0,b"",False),"fprint0")
    check("find",Path("names").read_bytes(),run(gnu,["find","tree","-type","f","-print0"])[1],"fprint0 contents")
    Path("names").unlink()
    check("find",run(rb,["find","tree/sub","-delete"]),(0,b"",False),"delete")
    assert not Path("tree/sub").exists() and Path("tree/a.c").read_bytes()==b"hello\n"
    for opts,data in [([],b""),(["-r"],b""),([],b"one 'two words' three\\ four\n"),
        (["-0"],b"a b\0\n\0z\0"),(["-d",","],b"a,'b',c"),
        (["-I","@"],b"a b\nc d\n"),(["-n2"],b"a b c d e\n"),
        (["-L1"],b"a b\nc d\n"),(["-E","STOP"],b"a\nSTOP\nc\n"),
        (["-n1","-P2"],b"a b c d\n"),(["-0","-n500"],b"abc\0"*3000),(["-d\\t"],b"a\tb\tc"),
        (["--max-args=1"],b"a b\n"),(["--replace=@"],b"one two\nthree\n")]:
        compare(["xargs",*opts,"echo",*(["x@x"] if any("@" in o for o in opts) else [])],data,"-P2" in opts)
    for code in (0,1,42,126,127,255):
        compare(["xargs","-n1","sh","-c",f"exit {code}"],b"a b c\n")
    compare(["xargs","no-such-command-rb"],b"a\n")
    compare(["xargs","-n1","cat"],b"alpha beta gamma\n")
    Path("args").write_bytes(b"abc\ndef\n")
    compare(["xargs","-a","args","sh","-c","cat"],b"stdin\n")
    # A fatal child must not orphan an already running peer.
    p=run(rb,["xargs","-P2","-n1","sh","-c",'if test "$0" = bad; then exit 255; fi; sleep .1; echo done >joined'],b"good bad\n")
    check("xargs",(p[0],Path("joined").read_bytes()),(124,b"done\n"),"wait after 255")

    for a,b in [(b"",b""),(b"a\n",b"b\n"),(b"a\n",b"a"),(b"",b"b\n"),
               (b"a\nb\nc\nd\n",b"a\nc\nx\nd\ne\n"),(b"abc\n123",b"abc\n12\n"),(b"hello\tk\n",b"hello\tk\n")]:
        Path("a").write_bytes(a)
        Path("b").write_bytes(b)
        for opts in [[],["-s"],["-l"],["-n","1"],["-i","1"]]:
            compare(["cmp",*opts,"a","b"])
        for opts in [[],["-s"],["-tw","32"],["-w","40"]]:
            compare(["sdiff",*opts,"a","b"])
        compare(["diff","-u","-L","old","-L","new","a","b"])
        if a!=b:
            patch = run(gnu,["diff","-u","a","b"])[1]
            for opts,want in [(["--dry-run"],a),([],b),(["-R"],a)]:
                out=run(rb,["patch","-s",*opts,"a"],patch)
                check("patch",(out,Path("a").read_bytes()),((0,b"",False),want),(opts,patch))
            own=run(rb,["diff","-u","a","b"])[1]
            check("patch",run(gnu,["patch","-s","-o","-","a"],own),(0,b,False),"GNU consumes Rustbox patch")
    Path("a").write_bytes(b"old\n")
    for patch in [b"garbage",b"@@ -1 +1 @@\n-missing\n+new\n", b"@@ -1 +1 @@\n-old\n+new\n@@ -3 +3 @@\n-no\n+oops\n", b"@@ -1 +1 @@\n-old\n+new\njunk\n"]:
        before=Path("a").stat().st_ino
        code=run(rb,["patch","a"],patch)[0]
        check("patch",(code in (1,2),Path("a").stat().st_ino,Path("a").read_bytes()),(True,before,b"old\n"),patch)
    for a,b,c in [(b"a\n",b"a\n",b"a\n"),(b"a\n",b"b\n",b"c\n"),(b"a\n",b"b\n",b"a\n"),
                  (b"l\nb\nc\n",b"a\nb\nc\n",b"a\nb\nr\n"),(b"a\n",b"a\n",b"a\nb\n"),
                  (b"a\nx\nc\ns\nq\n",b"a\nb\nc\nt\nq\n",b"a\nb\nc\nz\nq\no\n")]:
        for path,content in zip("abc",[a,b,c]):Path(path).write_bytes(content)
        for opts in [[],["-m"],["-mE"],["-m","-L","ONE","-L","BASE","-L","TWO"]]:
            compare(["diff3",*opts,"a","b","c"])
    # Exercise unified diffs and hunks at independent edit positions.
    import random
    rng=random.Random(612)
    for n in range(32):
        old=[f"line-{i}\n".encode() for i in range(30)]
        new=old.copy()
        for j in range(5):
            start=rng.randrange(len(new)+1)
            new[start:start+rng.randrange(4)]=[f"edit-{j}\n".encode()]*rng.randrange(4)
        Path("a").write_bytes(b"".join(old))
        Path("b").write_bytes(b"".join(new))
        patch=run(rb,["diff","-u","a","b"])[1]
        expected=(0,b"".join(new),False)
        for tool in [gnu,rb]:
            check("patch",run(tool,["patch","-s","-o","-","a"],patch),expected,("roundtrip",n,tool))
    for n in (8191,8192,8193,17000000):
        Path("a").write_bytes(b"z"*n+b"x")
        Path("b").write_bytes(b"z"*n+b"y")
        compare(["cmp","-s","a","b"])
    for raw,want in [(b"",b"empty"),(b"abc\n",b"ASCII text"),(b"!<arch>\n",b"current ar archive"),
                     (b"!<thin>\n",b"thin ar archive"),(b"\xd0\r\xfe\xed",b"Device Tree Blob"),
                     (bytes(0x38)+b"ARM\x64",b"Linux kernel ARM64 boot executable Image, little-endian"),
                     (bytes(0x202)+b"HdrS",b"Linux kernel x86 boot executable bzImage")]:
        check("file",run(rb,["file","-b","-"],raw),(0,want+b"\n",False),want)
    for path,want in [("tree",b"directory"),("tree/link",b"symbolic link to a.c"),("tree/a.c",b"ASCII text")]:
        check("file",run(rb,["file","-b",path]),(0,want+b"\n",False),path)
    check("file",run(rb,["file","-Lb","dirlink"]),(0,b"directory\n",False),"follow directory symlink")
    # Put the PIE flag just inside, across and beyond the 128 KiB magic prefix.
    for offset in (131008, 131064, 131072, 200000):
        for needed in (False, True):
            hdr = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\2\1\1", 3, 62, 1, 1, 64, 0, 0, 64, 56, 1, 0, 0, 0)
            phdr = struct.pack("<IIQQQQQQ", 2, 4, offset, 0, 0, 48, 48, 8)
            table = struct.pack("<6Q", 0x6ffffffb, 0x08000000, int(needed), 1, 0, 0)
            Path("pie").write_bytes((hdr+phdr).ljust(offset,b"\0")+table)
            want = b"dynamically linked" if needed else b"static-pie linked"
            check("file",want in run(rb,["file","-b","pie"])[1],True,(offset,needed))
            check("file",b"linked" in run(rb,["file","-b","-P","bytes=4096","pie"])[1],False,"limit")
    arch = {"aarch64":b"ARM aarch64","x86_64":b"x86-64"}[os.uname().machine]
    desc=run(rb,["file","-b",str(rb/"sed")])[1]
    check("file",desc.startswith(b"ELF 64-bit LSB") and arch in desc and (b"static-pie linked" if arch==b"x86-64" else b"statically linked") in desc,True,desc)
print(dict(passed),len(failed),"failures")
for fail in failed[:30]:print(fail)
sys.exit(bool(failed))
