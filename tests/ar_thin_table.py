# SPDX-License-Identifier: GPL-3.0-or-later
"""Check public ar listing using ordinary files and GNU-generated thin archives."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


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
    assert not (root / "wrong.a").exists()
    reject(["cDPrST", "wrong.a", paths[1]])
    assert not (root / "wrong.a").exists()
