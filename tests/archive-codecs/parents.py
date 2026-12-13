"""Measure repeated parent lookup and compare extracted trees on a Linux tmpfs."""
from io import BytesIO
from pathlib import Path
import os
import resource
import stat
from statistics import median
import subprocess
import sys
import tarfile
import tempfile
import time

if not __debug__:
    sys.exit("enable assertions")
previous, current = (Path(p).absolute() for p in sys.argv[1:])
paths = [f"tree/d{i}/a/b/c/d/e/f/g/h/i/j" for i in range(16)]
payloads = {f"{p}/{j}": f"{i}.{j}\n".encode() for i, p in enumerate(paths) for j in range(128)}
os.umask(0o022)


def add(archive, path, kind, mode, data=b""):
    entry = tarfile.TarInfo(path)
    entry.type, entry.mode, entry.size = kind, mode, len(data)
    entry.mtime = 123456789
    archive.addfile(entry, BytesIO(data))


def cpu():
    r = resource.getrusage(resource.RUSAGE_CHILDREN)
    return r.ru_utime + r.ru_stime


def extract(binary, dst):
    dst.mkdir()
    before = cpu()
    start = time.monotonic()
    subprocess.run([binary, "-xf", "inputs.tar", "-C", dst], check=True)
    elapsed = time.monotonic() - start
    used = cpu() - before
    tree = {}
    for file in dst.rglob("*"):
        path = str(file.relative_to(dst))
        info = file.lstat()
        if stat.S_ISREG(info.st_mode):
            assert file.read_bytes() == payloads[path]
        else:
            assert stat.S_ISDIR(info.st_mode)
        tree[path] = info.st_mode, info.st_mtime if path in payloads or path in paths else None
    assert set(payloads) <= tree.keys()
    for path in paths:
        assert tree[path] == (stat.S_IFDIR | 0o751, 123456789), (path, tree[path])
    print(binary, dst, round(used, 4), "CPU s", round(elapsed, 4), "wall s", flush=True)
    return tree, used


with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
    os.chdir(tmp)
    with tarfile.open("inputs.tar", "w") as archive:
        for path in paths:
            add(archive, path, tarfile.DIRTYPE, 0o751)
            for j in range(128):
                name = f"{path}/{j}"
                add(archive, name, tarfile.REGTYPE, 0o640, payloads[name])
    reference, _ = extract("/usr/bin/tar", Path("gnu"))
    samples = {previous: [], current: []}
    for i in range(3):
        for binary in ((previous, current) if i % 2 == 0 else (current, previous)):
            tree, used = extract(binary, Path(f"out-{i}-{int(binary == current)}"))
            assert tree == reference
            samples[binary].append(used)
    print(len(reference), "entries matched, median CPU s", *(round(median(s), 4) for s in samples.values()))
    with tarfile.open("modes.tar", "w") as archive:
        add(archive, "a/b/c", tarfile.REGTYPE, 0o666, b"ok")
        add(archive, "d/e", tarfile.DIRTYPE, 0o777)
    for mask in (0o002, 0o022, 0o027, 0o077):
        for i, binary in enumerate(("/usr/bin/tar", current)):
            dst = Path(f"modes-{mask}-{i}")
            dst.mkdir()
            subprocess.run([binary, "-xpf", "modes.tar", "-C", dst], check=True, umask=mask)
            modes = [stat.S_IMODE((dst / p).stat().st_mode) for p in ("a", "a/b", "a/b/c", "d", "d/e")]
            parent = 0o777 & ~mask
            assert modes == [parent, parent, 0o666, parent, 0o777], (binary, mask, modes)
    print("4 umasks matched GNU for implicit parents and explicit file and directory modes")
    os.chdir("..")
