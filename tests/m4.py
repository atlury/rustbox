"""Compare installed m4 with GNU, writing a trace for proofs/M4.lean to stdout."""
from pathlib import Path
import os, subprocess as sp, sys, tempfile

rb = Path(sys.argv[1]).resolve() / "m4"
gnu = Path("/usr/bin/m4")
env = dict(PATH="/usr/bin:/bin", LC_ALL="C")
assert not rb.samefile(gnu) and b"GNU M4" in sp.check_output([gnu, "--version"])
checks = 0

def run(tool, source, *args):
    p = sp.run(["m4", *args], executable=tool, env=env, input=source.encode(),
               capture_output=True, timeout=15)
    assert b"Sanitizer:" not in p.stderr, p.stderr
    return p.returncode, p.stdout, p.stderr

def compare(source, *args):
    global checks
    want = run(gnu, source, *args)
    got = run(rb, source, *args)
    # GNU may add a second line with an incidental libc errno for exit 127.
    if source == "syscmd(`exit 127')sysval":
        assert want[2].startswith(b"m4: syscmd subprocess failed\n")
        want = (*want[:2], b"m4: syscmd subprocess failed\n")
    assert got == want, (source[:120], args, str(got)[:240], str(want)[:240])
    checks += 1
    return got

with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    for text, pattern in [
        ("abc", r"\(ab\)"), ("abc", "(ab)"), ("aaa", "a+"), ("aaa", r"a\+"),
        ("b", "a?b"), ("b", "a|b"), ("b", r"a\|b"), ("abb", r"ab\{2\}"),
        ("abb", "ab{2}"), ("12z", "[0-9]+"), ("xy", "[[:alpha:]]"),
        ("xx", r"\(x\)\1"), ("x\ny", "^y"), ("x\ny", "x.y"), ("abc", r"\w+"),
        ("foo", r"\(fo+\)$"), ("xaxb", "ab"), ("abc", "z*"),
        ("bbaaa", r"\(a+\)"), ("1234", "[0-9][0-9]*"), ("ab{2}", r"ab\{2\}"),
    ]:
        compare(f"regexp(`{text}',`{pattern}')")
        compare(f"patsubst(`{text}',`{pattern}',`<\\&>')")
    compare("patsubst(`ab cd',`\\([a-z]+\\)',`[\\1]')")
    for op in ("syscmd", "esyscmd"):
        for status in (0, 1, 2, 126, 127, 128, 129, 137, 191, 255):
            rc, out, err = compare(f"{op}(`exit {status}')sysval")
            print(op, status, rc, out.decode())
    compare("before syscmd(`printf mid') after")
    compare("define(`a',`expanded')esyscmd(`printf a')")
    Path("big").write_bytes(b"." * 262145)
    compare("len(esyscmd(`cat big'))")
    for n in range(9):
        for count in range(5):
            text = "a" * n
            pattern = "a" + "\\{" + str(count) + "\\}"
            rc, out, _ = compare(f"regexp(`{text}',`{pattern}')")
            print("interval", n, count, rc, out.decode())
        rc, out, _ = compare(f"patsubst(`{text}',`',`_')")
        print("empty", n, rc, out.decode())
    for a in range(4):
        for b in range(4):
            source = f"divert({a})A`'divert({b})B`'divert(0)C"
            rc, out, _ = compare(source)
            print("diversion", a, b, rc, out.decode())
    Path("inc").mkdir()
    Path("inc/s").write_text("X\n")
    compare("include(`s')sinclude(`missing')", "-Iinc", "-DX=ok")
    compare("", "-DX=one", "inc/s", "-UX", "inc/s", "-DX=two", "inc/s")
    compare("include(`missing')")
    compare("m4exit(23)")
    compare("define(`x',`$10')", "--warn-macro-sequence")
    compare("define(`x',`Y')x", "-dafeq", "-tx")
    for tool in (gnu, rb):
        Path("trace").write_bytes(b"prior\n")
        assert run(tool, "define(x,y)", "--trace=define", "--debugfile=trace") == (0,b"",b"")
        assert Path("trace").read_bytes() == b"prior\nm4trace: -1- define\n"
    for writer, reader in ((gnu, rb), (rb, gnu)):
        assert run(writer, "define(`key',`base')pushdef(`key',`top')divert(2)END", "-Fstate") == (0,b"",b"")
        assert run(reader, "divert(0)key popdef(`key')key ", "-Rstate") == (0,b"top base END",b"")
    for bad, status in [(b"V2\n",63), (b"V1\nT4,9\nab",1),
                        (b"V1\nT1,18446744073709551615\na",1)]:
        Path("bad").write_bytes(bad)
        rc, out, err = run(rb, "unexpected", "-Rbad")
        assert rc == status and not out and err
    rc, path, err = run(rb, "mkstemp(`private-XX')")
    assert not rc and not err and Path(path.decode()).stat().st_mode & 0o777 == 0o600
    assert run(rb, "define(a,a(a))a", "-L16")[0] == 1
    print(f"{checks} differential checks passed", file=sys.stderr)
