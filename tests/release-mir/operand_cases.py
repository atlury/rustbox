"""GNU operands, block conversions and decimal sequences in offline guests."""
import shlex, subprocess
from offline_guest import run


def cases():
    for size in (1, 3, 7, 256, 512, 1023):
        for conv in ("swab", "sync", "lcase", "ucase", "block", "unblock"):
            yield ["dd", "status=none", f"ibs={size}", "obs=13", "cbs=8", "conv="+conv], "bytes"
        yield ["dd", "status=none", "iflag=fullblock", f"bs={size}", "skip=1", "count=3"], "bytes"
    for name in ("expand", "unexpand", "fold"):
        for n in (1, 3, 8, 15):
            yield [name, "-w" if name == "fold" else "-t", str(n)], "tabs"
    for first in (0, 98, 998, 999998, 10**24-2):
        for step in (1, 2, 7):
            yield ["seq", "-s,", str(first), str(step), str(first+21)], "empty"
    for n in (-77, 0, 91):
        for fmt in ("%+08d", "%#x", "%#o", "%12.3f", "%.3e", "%g", "%c"):
            yield ["printf", fmt, str(n)], "empty"
    for opt in ("-n", "-e", "-E"):
        yield ["echo", opt, r"a\tb\012c"], "empty"


def prepare(root, gnu):
    (root/"bytes").write_bytes(bytes(range(256))*4 + b"a\nBC\n")
    (root/"tabs").write_bytes(b"\tab\tc\n   a   b\n \t  xy")
    (root/"empty").touch()
    (root/"etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n")
    (root/"etc/group").write_text("root:x:0:\n")
    script = ""
    for i, (args, source) in enumerate(cases()):
        out = subprocess.check_output([gnu/args[0], *args[1:]], input=(root/source).read_bytes(),
                                      env={"LC_ALL":"C"}, timeout=10)
        (root/f"expected{i}").write_bytes(out)
        script += f"i={i}; /rb/{shlex.join(args)} <{source} >got; /bin/busybox cmp got expected{i}\n"
    print(i+1, "GNU comparisons")
    return script + r'''
i=tee
tee one two <bytes >three
for f in one two three; do /bin/busybox cmp "$f" bytes; done
i=env
[ "$(env -i NAME='a b' /rb/printenv NAME)" = "a b" ]
[ "$(env -S '/rb/echo "a b" c')" = 'a b c' ]
[ "$(getopt -o a:b -- -b -a 'x y' tail)" = " -b -a 'x y' -- 'tail'" ]
i=getopt
GETOPT_COMPATIBLE=1 getopt >got
[ "$(/bin/busybox cat got)" = ' --' ]
rc=0
GETOPT_COMPATIBLE=1 getopt >/dev/full 2>err || rc=$?
[ "$rc" = 3 ] && [ -s err ] || exit 1
i=identity
[ "$(id -u)" = 0 ]
[ "$(id -g)" = 0 ]
[ "$(whoami)" = root ]
[ "$(groups)" = root ]
[ "$(arch)" = "$(uname -m)" ]
[ "$(OMP_NUM_THREADS=1 nproc)" = 1 ]
/rb/true
if /rb/false; then exit 1; fi
/rb/sleep 0
/rb/yes ok | /bin/busybox head -n 2 >got
[ "$(/bin/busybox cat got)" = "ok
ok" ]
'''


run("operands", "dd echo env expand fold groups id nproc printenv printf seq sleep tee false true "
    "getopt arch uname unexpand whoami yes", prepare)
