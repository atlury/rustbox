"""Compare staged M4 streams to GNU M4 in separate offline Linux guests."""
import subprocess
from offline_guest import run


def prepare(root, gnu):
    env = dict(LC_ALL="C", PATH="/usr/bin:/bin")
    assert b"GNU M4" in subprocess.check_output([gnu, "--version"], env=env)
    ops = "+ - * / % << >> < <= > >= == != & ^ | && ||".split()
    cases = ["".join(f"eval({a} {x} {b} {y} {c})\n"
                     for a,b,c in [(5,3,2),(3,3,3),(2,1,1),(9,4,2)] for x in ops for y in ops),
             "".join(f"eval({v},{r},5)\n" for v in (-255,-1,0,1,255) for r in range(1,37)),
             "".join(f"divert({a})A`'divert({b})B`'divert(0)C\n" for a in range(4) for b in range(4)),
             "define(`f',`$#:$1:$2:$3')f(1,`x,y',(z))m4wrap(`A')m4wrap(`B')",
             "translit(`abzy',`a-z',`z-a')format(`%04d:%s',7,`ok')",
             "include(`inc')sinclude(`absent')__line__\n"]
    (root / "inc").write_text("define(`x',`Y')x\n")
    for n in (8192, 16384, 65536):
        for delta in (-2,-1,0,1,2):
            pre = "changequote(`<<<',`>>>')dnl\n"
            cases.append(pre.ljust(n+delta, ".") + "<<<a<<<b>>>c>>>\n__line__\n")
            cases.append(("dnl" + "."*(n+delta-4) + "\n") + "define(`key',`v')key\n__line__\n")
            cases.append("len(`" + "a"*(n+delta) + "')\n")
    script = ""
    def reference(text, *args):
        return subprocess.run(["m4", *args], executable=gnu, cwd=root, input=text.encode(),
                              env=env, check=True, capture_output=True, timeout=10).stdout
    for i, text in enumerate(cases):
        (root / f"in{i}").write_text(text)
        (root / f"out{i}").write_bytes(reference(text))
        script += f"i={i}; /rb/m4 <in{i} >got; /bin/busybox cmp got out{i}\n"
        script += f"/rb/m4 -i <in{i} >got; /bin/busybox cmp got out{i}\n"
    setup = "define(`key',`base')pushdef(`key',`" + "x"*16385 + "')divert(2)END"
    use = "divert(0)len(key) popdef(`key')key "
    (root / "setup").write_text(setup)
    (root / "use").write_text(use)
    reference(setup, "-Fstate")
    want = reference(use, "-Rstate")
    assert want == b"16385 base END"
    (root / "result").write_bytes(want)
    return script + """
/rb/m4 -Fnew <setup
for f in state new; do
    /rb/m4 -R$f <use >got
    /bin/busybox cmp got result
done
"""


run("m4", "m4", prepare)
