"""Exercise the installed macro processor while stdin is still open."""
from pathlib import Path
import os, select, signal, subprocess as sp, sys, tempfile, time

rb = Path(sys.argv[1]).resolve() / "m4"
gnu = Path("/usr/bin/m4")
assert not rb.samefile(gnu)
env = dict(PATH="/usr/bin:/bin", LC_ALL="C")

def read(p, want):
    got = b""
    deadline = time.monotonic() + 8
    while len(got) < len(want):
        if not select.select([p.stdout], [], [], max(0, deadline-time.monotonic()))[0]:
            raise AssertionError(("blocked before EOF", p.args, got[:80], want[:80]))
        piece = os.read(p.stdout.fileno(), len(want) - len(got))
        if not piece:
            break
        got += piece
    assert got == want, (p.args, got[:100], want[:100])

def exercise(tool, flag):
    p = sp.Popen([tool, flag], stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE, env=env)
    def send(data, want=b""):
        p.stdin.write(data)
        p.stdin.flush()
        read(p, want)
    try:
        send(b"ready\n", b"ready\n")
        p.send_signal(signal.SIGINT)
        send(b"changeword\n", b"changeword\n")
        send(b"define(`item',`[$1]')dnl\nitem(`one\n")
        send(b"two')\n", b"[one\ntwo]\n")
        send(b"divert(3)later\ndivert(0)now\n", b"now\n")
        send(b"undivert(3)dnl\n", b"later\n")
        send(b"changequote(`<<',`>>')dnl\n<")
        send(b"<item(test)>")
        send(b">\n", b"item(test)\n")
        send(b"changecom(<</*>>,<<*/>>)dnl\n/* item(1) *")
        send(b"/\n", b"/* item(1) */\n")
        send(b"include(<<extra>>)dnl\n", b"from file\n")
        send(b"x" * 8200 + b"\n", b"x" * 8200 + b"\n")
        send(b"m4wrap(<<done>>)dnl\n")
        p.stdin.close()
        read(p,b"done")
        assert p.wait(8) == 0 and p.stdout.read() == b"" and p.stderr.read() == b""
    finally:
        if p.poll() is None:
            p.kill()
        p.wait()

with tempfile.TemporaryDirectory() as d:
    os.chdir(d)
    Path("extra").write_bytes(b"from file\n")
    for flag in ["-i", "--interactive"]:
        for tool in (gnu, rb):
            exercise(tool,flag)
    for data in [b"prefix `unterminated", b"define(x,", b"abc\n__line__\n", b"m4exit(7)"]:
        def run(tool):
            r = sp.run(["m4","-i"],executable=tool, input=data, capture_output=True,timeout=10,env=env)
            return r.returncode, r.stdout, r.stderr
        assert run(rb) == run(gnu), (data, run(rb), run(gnu))
    # A pipe may merge writes. Use regular files to put each half of a
    # delimiter on opposite sides of the reader's 8 KiB refill boundary.
    body = bytearray(b"changequote(`<<',`>>')dnl\nchangecom(<</*>>,<<*/>>)dnl\n")
    for left, right in [(b"<", b"<__line__>>"), (b"<<__line__>", b">"),
                        (b"/", b"* __line__ */"), (b"/* __line__ *", b"/"),
                        (b"__li", b"ne__")]:
        body.extend(b" " * (-(len(body) + len(left)) % 8192))
        body.extend(left + right + b"\n__line__\n")
    Path("boundary").write_bytes(body)
    for args, data in [(["boundary"], b""), ([], b"include(`boundary')")]:
        def expand(tool):
            return sp.check_output([tool, "-i", *args], input=data, env=env, timeout=10)
        assert expand(rb) == expand(gnu)
    print("Interactive M4 pipe, interrupt, includes, diversions and EOF checks passed")
