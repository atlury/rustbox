"""Check Linux generator file effects and confinement errors on real binaries."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

bison, flex = (Path(arg).resolve() for arg in sys.argv[1:])
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for binary, grammar in ((bison, b"%%\ns: ;\n"), (flex, b"%option noyywrap\n%%\na ;\n")):
        source = b"source-\xff"
        output = b"output-\xfe"
        with open(source, "wb") as f:
            f.write(grammar)
        subprocess.run([binary, "-o", output, source], check=True)
        assert os.stat(output).st_size > 0
        os.remove(output)
        for link in (os.link, os.symlink):
            link(source, output)
            result = subprocess.run([binary, "-o", output, source], capture_output=True)
            assert result.returncode == 1 and result.stderr
            with open(source, "rb") as f:
                assert f.read() == grammar
            os.remove(output)
        for syscall, occurrence in (("landlock_restrict_self", 1), ("prctl", 2)):
            result = subprocess.run([
                "strace", "-o", os.devnull, "-e", f"inject={syscall}:error=EPERM:when={occurrence}",
                binary, "-o", output, source,
            ], capture_output=True)
            assert result.returncode == 1 and not os.path.exists(output), result.stderr

    # Both applets must acquire the output lock before truncation.
    import fcntl
    import time

    for binary, grammar in ((bison, b"%%\ns: ;\n"), (flex, b"%%\na ;\n")):
        src = Path("grammar")
        src.write_bytes(grammar)
        with open("locked", "w+b") as dest:
            dest.write(b"original")
            dest.flush()
            fcntl.flock(dest, fcntl.LOCK_EX)
            with subprocess.Popen([binary, "-o", "locked", src]) as proc:
                deadline = time.monotonic() + 5
                while proc.poll() is None and time.monotonic() < deadline:
                    if "lock" in Path(f"/proc/{proc.pid}/wchan").read_text():
                        break
                    time.sleep(0.005)
                try:
                    assert proc.poll() is None and Path("locked").read_bytes() == b"original"
                finally:
                    fcntl.flock(dest, fcntl.LOCK_UN)
                assert proc.wait(timeout=5) == 0
        assert Path("locked").read_bytes() != b"original"
