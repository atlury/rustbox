# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare thin archive creation and listing with GNU ar through the executable."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
from threading import Barrier


binary = Path(sys.argv[1]).resolve()
environment = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}


def run(command, args, unprivileged=False, **limits):
    ids = {"user": 65534, "group": 65534, "extra_groups": ()} if unprivileged and os.geteuid() == 0 else {}
    result = subprocess.run(
        [*command, *args], capture_output=True, cwd=root, env={**environment, **limits}, timeout=10, **ids,
    )
    return result.returncode, result.stdout, result.stderr


def compare(*args):
    assert run([binary, "ar"], args) == run(["ar"], args), args


def reject(args, **limits):
    status, output, diagnostic = run([binary, "ar"], args, **limits)
    assert status and not output and diagnostic, (args, status, output, diagnostic)


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    sub = root / "sub"
    obj = sub / "obj"
    obj.mkdir(parents=True)
    names = [b"x", b"object-\xff", b"long file name.o"]
    for i, name in enumerate(names):
        (obj / os.fsdecode(name)).write_bytes(b"x" * (i + 1))
    archive = b"sub/lib.a"
    paths = [b"sub/obj/" + name for name in names]
    assert run(["ar"], ["crST", archive, *paths]) == (0, b"", b"")
    (obj / "x").write_bytes(b"modified after archive creation")
    for operand in [archive, b"./sub/lib.a", b"sub//lib.a"]:
        prefix = operand[:operand.rindex(b"/") + 1]
        for options in [["t"], ["tv"], ["tP"], ["-t", "--thin"], ["--thin", "t"]]:
            compare(*options, operand)
        for name in names:
            compare("t", operand, name)
            compare("tP", operand, prefix + b"obj/" + name)

    compare("tP", archive, b"object-\xfe")
    root.chmod(0o755)
    sub.chmod(0o111)
    obj.chmod(0o111)
    try:
        args = ["t", archive]
        expected = run(["ar"], args, unprivileged=True)
        assert expected[0] == 0 and expected[1]
        assert run([binary, "ar"], args, unprivileged=True) == expected
    finally:
        sub.chmod(0o755)
        obj.chmod(0o755)
    reject(["t", archive], RUSTBOX_MAX_ITEM_BYTES="32")
    data = b"!<arch>\n" + b"x" * 128
    reader, writer = os.pipe()
    with os.fdopen(reader, "rb", buffering=0) as stream, os.fdopen(writer, "wb", buffering=0) as producer:
        producer.write(data)
        result = subprocess.run([binary, "ar", "t", "/dev/stdin"], stdin=stream, capture_output=True,
                                env={**environment, "RUSTBOX_MAX_ITEM_BYTES": "8"}, timeout=5)
        assert (result.returncode, result.stdout, result.stderr) == (1, b"", b"ar: /dev/stdin: File too large\n")
        producer.close()
        assert stream.read() == data[9:]
    reject(["t", archive], RUSTBOX_MAX_ENTRIES="1")
    (obj / "x").unlink()
    compare("t", archive, names[1])
    (obj / "x").symlink_to(obj / "long file name.o")
    reject(["t", archive])
    (obj / "x").unlink()
    os.mkfifo(obj / "x")
    reject(["t", archive])
    for member in [paths[0], b"sub/absent", b"sub/obj", b"../outside"]:
        reject(["cDPrST", "wrong.a", member])
        assert not (root / "wrong.a").exists()
    (obj / "x").unlink()
    (obj / "x").write_bytes(b"abc")
    for flags in ["cDPrST", "qcST", "rcUST"]:
        for members in [[], paths, [archive], [archive, archive]]:
            output = b"sub/out.a" if members == paths else b"out.a"
            target = root / os.fsdecode(output)
            args = [flags, output, *members]
            assert run([binary, "ar"], args) == (0, b"", b""), args
            actual = target.read_bytes()
            listing = run(["ar"], ["t", output])
            assert listing[0] == 0, listing
            target.unlink()
            assert run(["ar"], args) == (0, b"", b""), args
            assert listing == run(["ar"], ["t", output])
            if members != [archive, archive]:
                assert actual == target.read_bytes(), args
            target.unlink()
    for limits in [dict(RUSTBOX_MAX_ENTRIES="1"), dict(RUSTBOX_MAX_ITEM_BYTES="8")]:
        reject(["cDPrST", "out.a", *paths], **limits)
        assert not (root / "out.a").exists()
    target = root / "out.a"
    target.write_bytes(b"preserve this destination")
    reject(["cDPrST", "out.a", *paths])
    assert target.read_bytes() == b"preserve this destination"
    target.unlink()
    target.symlink_to(obj / "x")
    reject(["cDPrST", "out.a", *paths])
    assert target.is_symlink() and (obj / "x").read_bytes() == b"abc"
    (sub / "alias").symlink_to(obj)
    reject(["cDPrST", "sub/alias/../bad.a", paths[1]])
    assert not (sub / "bad.a").exists()
    assert run(["ar"], ["crUST", "sub/dated.a", *paths]) == (0, b"", b"")
    (obj / "x").write_bytes(b"new contents")
    for command in [["ar"], [binary, "ar"]]:
        args = ["cDPrST", "wrapped.a", "sub/dated.a"]
        assert run(command, args) == (0, b"", b"")
        data = (root / "wrapped.a").read_bytes()
        if command == ["ar"]:
            expected = data
        else:
            assert data == expected
        (root / "wrapped.a").unlink()
    (obj / "x").write_bytes(b"x" * 2048)
    reject(["cDPrST", "wrapped.a", "sub/dated.a"], RUSTBOX_MAX_ITEM_BYTES="1024")
    assert not (root / "wrapped.a").exists()
    for flags in ["mPiT", "miST", "misT"]:
        before = (root / os.fsdecode(archive)).read_bytes()
        compare(flags, "unused-position", archive)
        assert (root / os.fsdecode(archive)).read_bytes() == before
        assert run([binary, "ar"], [flags, "unused-position", "new.a"]) == (0, b"", b"ar: creating new.a\n")
        assert (root / "new.a").read_bytes() == b"!<arch>\n"
        (root / "new.a").unlink()
    (obj / "x").unlink()
    reject(["mPiT", "unused-position", archive])
    assert (root / os.fsdecode(archive)).read_bytes() == before

    def limit_output():
        resource.setrlimit(resource.RLIMIT_FSIZE, (8, 8))

    before_names = set(root.iterdir())
    result = subprocess.run([binary, "ar", "cDPrST", "limited.a", paths[1]], cwd=root,
                            capture_output=True, preexec_fn=limit_output, timeout=5)
    assert result.returncode == 1 and not result.stdout and result.stderr
    assert set(root.iterdir()) == before_names

    # Start competing creators together. The published archive identifies the winner.
    gate = Barrier(8)
    def create(member):
        (root / member).write_bytes(b"x")
        gate.wait(timeout=10)
        status, out, err = run([binary, "ar"], ["cDPrST", "winner.a", member])
        assert status in (0, 1) and not out and bool(err) == bool(status)
        return member if status == 0 else None

    with ThreadPoolExecutor(max_workers=gate.parties) as pool:
        names = [f"member-{i}" for i in range(gate.parties)]
        winners = [name for name in pool.map(create, names) if name]
    assert len(winners) == 1
    assert run(["ar"], ["t", "winner.a"]) == (0, (winners[0] + "\n").encode(), b"")
