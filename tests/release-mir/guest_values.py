"""Run in a disposable Linux guest with full and compact usr/bin arguments."""
from itertools import permutations
from pathlib import Path
import hashlib
import subprocess
import sys
import tempfile

help_names = """date dd echo env expr groups id nproc printenv printf seq sleep tee [ getopt arch uname
whoami yes chmod cp install kill df du link ln ls mkdir mkfifo shred mknod timeout nice chroot nohup
mktemp mv nl numfmt pathchk pwd rm rmdir split sync tac touch truncate stty tty unlink base64""".split()


def run(root, *args, data=b"", reject=False):
    p = subprocess.run([root / args[0], *args[1:]], input=data, capture_output=True,
                       timeout=10, env=dict(PATH=str(root), LC_ALL="C"))
    if reject and p.returncode == 1 and not p.stdout and p.stderr:
        return None
    if reject or p.returncode:
        raise ValueError((args, p.returncode, p.stderr[:120]))
    return p.stdout


def boundaries(root, directory):
    big = str(2**64)
    last = str(2**64-1)
    raw = b"YWJjZGVm"
    cases = [
        ("base64", "-w", b"abcdef", [
            ("0", raw), (" \t+4", b"YWJj\nZGVm\n"), ("0008", raw+b"\n"),
            (str(2**63-1), raw+b"\n"), (str(2**63), raw), ("9"*128, raw),
            ("-1", None), ("  +", None), ("+1x", None), ("2 ", None), ("9"*128+"x", None)]),
        ("numfmt", "--header=", b"h\n1K\n", [
            ("1", b"h\n1024\n"), (" \t+1", b"h\n1024\n"), (last, b"h\n1K\n"),
            ("0", None), ("1x", None), (big, None)]),
        ("cut", "-b", b"abc\n", [
            ("02", b"b\n"), ("0", None), ("1x", None), (big, None), (last, b"\n")]),
        ("split", "-n", b"abcdef", [
            ("02/03", b"cd"), ("0/1", None), ("3/2", None), ("2/x", None), ("1/"+big, None)]),
    ]
    count = 0
    for app, option, data, examples in cases:
        for arg, expected in examples:
            args = ["--from=iec", option+arg] if app == "numfmt" else [option, arg]
            if run(root, app, *args, data=data, reject=expected is None) != expected:
                raise ValueError((app, arg, expected))
            count += 1
    # Cross the 32-way merge limit with disjoint, interleaved input runs.
    for n in (1, 32, 33, 65):
        rows = [b"%05d\n" % j for j in range(n*128)]
        files = [directory / str(i) for i in range(n)]
        for i, f in enumerate(files):
            f.write_bytes(b"".join(rows[i::n]))
        for opts in ([], ["-T", directory]):
            if run(root, "sort", "-m", *opts, *reversed(files)) != b"".join(rows):
                raise ValueError(("sort", n, opts))
            count += 1
    print(root, count, "decimal and merge cases")


def check(root, file, names=help_names):
    digest = hashlib.sha256()
    for name in names:
        text = run(root, name, "--help")
        if not text.endswith(b"\n") or b"@PROG@" in text or name.encode() not in text:
            raise ValueError((name, text[:100]))
        digest.update(text + b"\0")
    count = 0
    for a, b in permutations(",:;|", 2):
        row = f"first{a}next{b}last\n".encode()
        for args, expected in [
            (("-d", a, "-d", b, "-f2"), b"last\n"),
            (("-d", b, "-d", a, "-f2"), f"next{b}last\n".encode()),
        ]:
            actual = run(root, "cut", *args, data=row)
            if actual != expected:
                raise ValueError((args, expected, actual))
            count += 1
    data = bytes(range(256))*257
    file.write_bytes(data)
    for n in (0, 1, 16384, len(data)-1, len(data)+1):
        for argv in ((), (file,)):
            if run(root, "tail", "-c", str(n), *argv, data=b"" if argv else data) != data[max(0, len(data)-n):]:
                raise ValueError((argv, n))
            count += 1
    if names:
        boundaries(root, file.parent)
        print(root, len(names), "help outputs", digest.hexdigest())
    print(root, count, "cut and tail cases")
    return digest.digest()


paths = sys.argv[1:]
if paths[:1] == ["--gnu"]:
    paths.pop(0)
    with tempfile.TemporaryDirectory() as d:
        check(Path("/usr/bin"), Path(d)/"tail", ())
if not paths:
    sys.exit("supply the staged usr/bin paths")
with tempfile.TemporaryDirectory() as d:
    if len({check(Path(p).resolve(), Path(d)/"tail") for p in paths}) != 1:
        sys.exit("help outputs differ between installations")
