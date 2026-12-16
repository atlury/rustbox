"""Create an LLVM object, then check Rustbox objdump -d logs from either guest."""
import re
import subprocess
import sys
from pathlib import Path

cases = ([f"prfm #{n}, [x0]" for n in range(32)] +
         [f"prfb #{n}, p0, [x0]" for n in range(16)] +
         [f"ptrue p0.b, #{n}" for n in range(32)] +
         [f"{op} {reg}{n}, [x1]" for op in ("ldr", "str") for reg in "bhsdq" for n in range(32)])


def assemble(lines, *args):
    return subprocess.check_output(["llvm-mc", "-triple=aarch64", "-mattr=+sve", *args],
                                   input=("\n".join(lines)+"\n").encode())


def words(lines):
    raw = re.findall(r"// encoding: \[([^\]]+)\]", assemble(lines, "-show-encoding").decode())
    if len(raw) != len(lines):
        raise ValueError("incomplete assembly")
    return [bytes(int(b, 16) for b in code.split(",")) for code in raw]


def verify(path):
    rows = re.findall(r"^ *([0-9a-f]+):\s+((?:[0-9a-f]{2} ){4})\s+(.+)$", path.read_text(), re.M)
    if len(rows) != len(cases) or any(text.startswith(".") for _, _, text in rows):
        raise ValueError(f"{path}: expected {len(cases)} decoded instructions, got {len(rows)} rows")
    emitted = words([text for _, _, text in rows])
    for i, ((address, raw, text), expected) in enumerate(zip(rows, words(cases))):
        if int(address, 16) != 4*i or bytes.fromhex(raw) != expected or emitted[i] != expected:
            raise ValueError((path, i, cases[i], text))
    print(path, len(rows), "ARM64 instructions reassembled")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.stdout.buffer.write(assemble(cases, "-filetype=obj"))
    for arg in sys.argv[1:]:
        verify(Path(arg))
