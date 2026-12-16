"""Compare staged byte/record filters to GNU coreutils on identical fixtures."""
import shlex, subprocess
from offline_guest import run


def cases():
    for opts in ("", "-n", "-b", "-s", "-v", "-A", "-nsET"):
        for src in ("all", "lines", "long"):
            yield ["cat", *opts.split()], src
    for span in ("1", "2-3", "2-5,4-8", "1,3,7-", "-4"):
        for mode in ("-b", "-c", "-f"):
            yield ["cut", mode, span], "lines"
            yield ["cut", "--complement", mode, span], "lines"
    for name in ("head","tail"):
        for n in ("0", "1", "3", "-2", "+2", "128"):
            for flag in ("-n", "-c"):
                yield [name, flag, n], "long"
    for source in ("lines", "long", "all"):
        yield ["tac"], source
        yield ["tac", "-s", ":"], source
    for width in (8,16,32):
        for fmt in ("x1","o1","u2","x4","d2"):
            yield ["od", "-An", "-v", "-t", fmt, "-w"+str(width)], "all"
    for delim in (",", r"\t:", r"\0;"):
        yield ["paste","-d",delim,"lines","words"], "empty"
        yield ["paste","-sd",delim,"words"], "empty"
    yield ["pr", "-t"], "words"
    yield ["fmt", "-w", "80"], "words"
    yield ["ptx"], "words"


def prepare(root, gnu):
    for name, data in {"all": bytes(range(256)), "empty": b"",
                       "lines": b"\ta\tb\t\n\n\ncc\nd:e\tf\r\nend",
                       "long": b"\n".join(b"x"*n+b":end" for n in (8191,8192,65535,65536)),
                       "words": b"one two three\nfour five six\n"}.items():
        (root / name).write_bytes(data)
    script = ""
    for i, (args,src) in enumerate(cases()):
        out = subprocess.check_output([gnu / args[0], *args[1:]], cwd=root, env={"LC_ALL":"C"},
                                      input=(root/src).read_bytes(), timeout=10)
        (root / f"want{i}").write_bytes(out)
        script += f"i={i}; /rb/{shlex.join(args)} <{src} >got; /bin/busybox cmp got want{i}\n"
    print(i+1, "GNU comparisons")
    return script + """
i=csplit
/rb/csplit -s lines 3
/rb/cat xx00 xx01 >got
/bin/busybox cmp got lines
i=pagers
for app in less more; do
    /rb/$app <all >got
    /bin/busybox cmp got all
done
"""


run("text", "cat cut head tail tac od paste pr fmt ptx csplit less more", prepare)
