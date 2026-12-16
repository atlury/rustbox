"""Compare staged M4 streams to GNU M4 in separate offline Linux guests."""
from pathlib import Path
import os, shutil, subprocess, sys, tempfile
sys.path.insert(0, "tests/rootfs")
from nine import boot, fixture

stage, packages, logs, gnu = map(Path, sys.argv[1:])
env = dict(LC_ALL="C", PATH="/usr/bin:/bin")
assert b"GNU M4" in subprocess.check_output([gnu, "--version"], env=env)

def prepare(root, arch, binaries, pkgs):
    fixture(pkgs, root, arch)
    shutil.copy(binaries / "m4", root / "m4")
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
    script = """#!/bin/sh
set -eu
trap 'echo BAD-$i; echo WAVE_FAIL; exec /bin/busybox sleep 200' EXIT
i=0
/bin/busybox mount -t proc proc /proc
"""
    def reference(text, *args):
        return subprocess.run(["m4", *args], executable=gnu, cwd=root, input=text.encode(),
                              env=env, check=True, capture_output=True, timeout=10).stdout
    for i, text in enumerate(cases):
        (root / f"in{i}").write_text(text)
        (root / f"out{i}").write_bytes(reference(text))
        script += f"i={i}; /m4 <in{i} >got; /bin/busybox cmp got out{i}\n"
        script += f"/m4 -i <in{i} >got; /bin/busybox cmp got out{i}\n"
    setup = "define(`key',`base')pushdef(`key',`" + "x"*16385 + "')divert(2)END"
    use = "divert(0)len(key) popdef(`key')key "
    (root / "setup").write_text(setup)
    (root / "use").write_text(use)
    reference(setup, "-Fstate")
    want = reference(use, "-Rstate")
    assert want == b"16385 base END"
    (root / "result").write_bytes(want)
    (root / "init").write_text(script + """
/m4 -Fnew <setup
for f in state new; do
    /m4 -R$f <use >got
    /bin/busybox cmp got result
done
trap - EXIT
echo WAVE_PASS
exec /bin/busybox sleep 200
""")

for arch in ("aarch64", "x86_64"):
    log = logs / (arch+"-m4.log")
    with tempfile.TemporaryDirectory(dir=logs) as tmp:
        boot(Path(tmp), arch, stage / arch / "full/usr/bin", packages / ("virt-"+arch),
             log, prepare, lan=False)
    result = log.read_text()
    if "WAVE_PASS" not in result or "BAD" in result or "Kernel panic" in result:
        raise SystemExit(result[-900:])
    print(arch, "M4 streams passed")
