"""Listing bytes, apparent file sizes and link identity in disposable guests."""
import shlex, subprocess
from offline_guest import run


def prepare(root, gnu):
    (root/"tree").mkdir()
    for i, name in enumerate((".hidden", "1.txt", "10.c", "2.c", "z.", "a b", "README", "line\nend", "é")):
        (root/"tree"/name).write_bytes(b"a" * (i*257))
    script = ""
    i = 0
    for ordering in ("", "-S", "-X", "-v"):
        for selection in ("", "-A", "-a"):
            # Dot entries have filesystem-dependent sizes. Exercise reverse size order instead.
            if ordering == "-S" and selection == "-a":
                selection = "-r"
            for rendering in ("", "-q", "-b"):
                args = ["ls", "-1", *ordering.split(), *selection.split(), *rendering.split(), "tree"]
                want = subprocess.check_output([gnu/"ls", *args[1:]], cwd=root, env={"LC_ALL":"C"}, timeout=10)
                (root/f"want{i}").write_bytes(want)
                script += f"i={i}; /rb/{shlex.join(args)} >got; /bin/busybox cmp got want{i} || {{ /bin/busybox cat got; echo expected; /bin/busybox cat want{i}; exit 1; }}\n"
                i += 1
    # Check GNU and an independent byte-key model before entering the guest.
    from itertools import product
    (root/"dots").mkdir()
    names = [bytes(t) for n in range(1, 6) for t in product(b".az", repeat=n)
             if bytes(t) not in (b".", b"..")]
    for name in names:
        (root/"dots"/name.decode()).touch()
    for reverse in (False, True):
        flag = "-1AXr" if reverse else "-1AX"
        order = sorted(names, key=lambda n: (n[n.rindex(b"."):] if b"." in n else b"", n),
                       reverse=reverse)
        want = b"".join(n+b"\n" for n in order)
        if subprocess.check_output([gnu/"ls", flag, "dots"], cwd=root,
                                   env={"LC_ALL":"C"}, timeout=10) != want:
            raise ValueError("extension model differs from GNU")
        (root/f"want{i}").write_bytes(want)
        script += f"i={i}; /rb/ls {flag} dots >got; /bin/busybox cmp got want{i}\n"
        i += 1
    return script + r'''
i=links
mkdir -p d/sub
link tree/2.c d/hard
ln -s ../tree/2.c d/soft
ln -L d/soft d/also
[ tree/2.c -ef d/hard ]
[ tree/2.c -ef d/also ]
[ ! -L d/also ]
ln -sr tree/2.c d/sub/rel
[ "$(/bin/busybox readlink d/sub/rel)" = ../../tree/2.c ]
i=fifo
mkfifo -m 640 d/pipe
[ -p d/pipe ]
[ "$(/bin/busybox stat -c %a d/pipe)" = 640 ]
i=du
du -b tree/2.c d/hard >got
[ "$(/bin/busybox wc -l <got)" = 1 ]
[ "$(/bin/busybox cut -f1 got)" = 771 ]
du -b -l tree/2.c d/hard >got
[ "$(/bin/busybox wc -l <got)" = 2 ]
i=df
/bin/busybox mount -t tmpfs -o size=8m tmpfs /tmp
df -kP /tmp >got
/bin/busybox grep -E '8192 +0 +8192 +0% +/tmp$' got
/bin/busybox dd if=/dev/zero of=/tmp/used bs=1024 count=1025
df -kP /tmp >got
/bin/busybox grep -E '8192 +1028 +7164 +13% +/tmp$' got
i=dircolors
echo 'DIR 01;34' >colors
dircolors -b colors >/out
/bin/busybox grep 'di=01;34' /out
'''


run("listing", "ls mkdir link ln mkfifo du df dircolors", prepare)
