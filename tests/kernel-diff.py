"""Differential tests for the installed Kbuild diff and its exit statuses."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

candidate = Path(sys.argv[1]).resolve() / "diff"
reference = Path("/usr/bin/diff")
if reference.samefile(candidate) or b"GNU diffutils" not in subprocess.check_output([reference, "--version"]):
    sys.exit("need independent GNU diffutils")

pattern = r"^.*\/\*.*__ignore_sync_check__.*\*\/.*$"
mark = b" /* __ignore_sync_check__ */\n"
fixtures = [
    (b"", b""), (b"", b"a\nb\n"), (b"a\nb\n", b""),
    (b"a\n", b"a"), (b"a\n", b"x\ny\n"), (b"a\0", b"x\0"),
    (b"one" + mark, b"two" + mark), (b"x\n", b"two" + mark),
    (b"one" + mark + b"x\n", b"two" + mark + b"y\n"),
    (b"one" + mark + b"same\nx\n", b"two" + mark + b"same\ny\n"),
    (b"same\n", b"one" + mark + b"same\n"), (b"x\n", None),
]

def run(exe, flags):
    out = subprocess.run([exe, *flags, "a", "b"], capture_output=True, env={"LC_ALL": "C"})
    return out.returncode, out.stdout, bool(out.stderr)

count = 0
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for left, right in fixtures:
        Path("a").write_bytes(left)
        if right is None:
            Path("b").unlink(missing_ok=True)
        else:
            Path("b").write_bytes(right)
        for flags in [[], ["-q"], ["-I", pattern], ["-I", pattern, "-q"]]:
            want = run(reference, flags)
            got = run(candidate, flags)
            if got != want:
                sys.exit(f"{flags} {left!r} {right!r}: {got} vs {want}")
            count += 1
print(f"{count} diff cases passed")
