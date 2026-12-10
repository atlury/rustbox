"""Check that rm reports failed directory verification before removing entries on Linux."""
import errno as errno_numbers
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path


def exercise(rustbox, root, option, populated):
    tree = root / "tree"
    child = tree / "child"
    trace = root / "trace"

    def fixture():
        tree.mkdir()
        if populated:
            child.write_bytes(b"preserved")

    def invoke(injection=()):
        return subprocess.run(
            ["strace", "-qq", "-yy", "-o", trace, "-e",
             "trace=openat,fstat,getdents64,unlinkat", *injection, rustbox, "rm", option, "tree"],
            cwd=root, capture_output=True, env={**os.environ, "LC_ALL": "C"},
        )

    fixture()
    baseline = invoke()
    assert baseline.returncode == 0 and not tree.exists(), baseline.stderr
    counts = Counter()
    targets = {}
    for line in trace.read_text().splitlines():
        match = re.match(r"(openat|fstat|getdents64)\(", line)
        if not match:
            continue
        call = match[1]
        counts[call] += 1
        if call == "openat":
            if '"tree",' in line and 'O_DIRECTORY' in line:
                targets[call] = counts[call]
        elif "openat" in targets and f"<{tree}>" in line:
            targets.setdefault(call, counts[call])
    assert targets.keys() == {"openat", "fstat", "getdents64"}, targets

    def inject(call, errno, occurrence):
        result = invoke(("-e", f"inject={call}:error={errno}:when={occurrence}"))
        log = trace.read_text()
        assert any(line.startswith(call + "(") and errno in line and "(INJECTED)" in line
                   for line in log.splitlines()), (call, errno, log)
        return result, log

    def diagnostic(errno):
        return b"rm: cannot remove 'tree': " + os.strerror(getattr(errno_numbers, errno)).encode() + b"\n"

    fixture()
    for call, offset, errors in (
        ("openat", 0, ("ENOSYS",)),
        ("fstat", 0, ("EIO", "EACCES", "ENOENT")),
        ("getdents64", 0, ("EIO", "EACCES", "ENOENT", "ENOSYS")),
        ("getdents64", 1, ("EIO", "ENOENT")),
    ):
        for errno in errors:
            result, log = inject(call, errno, targets[call] + offset)
            assert (result.returncode, result.stdout, result.stderr) == (1, b"", diagnostic(errno)), (
                option, populated, call, errno, result)
            assert "unlinkat(" not in log and tree.is_dir(), (call, errno, log)
            if populated:
                assert child.read_bytes() == b"preserved"

    result, log = inject("openat", "ENOENT", targets["openat"])
    expected = (0, b"") if option == "-rf" else (1, diagnostic("ENOENT"))
    assert (result.returncode, result.stderr) == expected and not result.stdout
    assert "unlinkat(" not in log and tree.is_dir()

    result, log = inject("openat", "EACCES", targets["openat"])
    expected = (1, diagnostic("EACCES")) if populated else (0, b"")
    assert (result.returncode, result.stderr) == expected and not result.stdout
    assert "unlinkat(" in log
    if populated:
        assert child.read_bytes() == b"preserved"
        child.unlink()
        tree.rmdir()
    else:
        assert not tree.exists()


def main():
    binary = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        rustbox = root / "rustbox"
        rustbox.symlink_to(binary)
        for option, populated in (("-d", False), ("-rf", False), ("-rf", True)):
            exercise(rustbox, root, option, populated)
    print("Passed 3 normal removals and 36 injected directory outcomes")


if __name__ == "__main__":
    main()
