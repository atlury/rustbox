"""Create an LLVM object, then check Rustbox objdump -d logs from either guest."""
import re
import subprocess
import sys
from pathlib import Path

cases = ([f"prfm #{n}, [x0]" for n in range(32)] +
         [f"prfb #{n}, p0, [x0]" for n in range(16)] +
         [f"ptrue p0.b, #{n}" for n in range(32)] +
         [f"{op} {reg}{n}, [x1]" for op in ("ldr", "str") for reg in "bhsdq" for n in range(32)])


# Every cyclic run of ones in every power-of-two lane, repeated to 64 bits.
for width in (2, 4, 8, 16, 32, 64):
    mask = (1 << width) - 1
    for ones in range(1, width):
        x = (1 << ones) - 1
        for shift in range(width):
            v = ((x << shift | x >> (width-shift)) & mask) * (((1 << 64)-1) // mask)
            cases.append(f"dupm z0.d, #0x{v:x}")
            cases.extend(f"{op} z0.d, z0.d, #0x{v:x}" for op in ("orr", "eor", "and"))


for n in range(31):
    for m in [0, 1, 15, 16, 30]:
        for op in ['add', 'sub', 'eor', 'orr', 'and']:
            for shift in (0, 1, 15, 31, 32, 63):
                cases.append(f'{op} x{n}, x{m}, x{30-n}, lsl #{shift}')
        for op in ['add', 'sub', 'mul', 'smax', 'smin', 'umin', 'umax']:
            for lanes in ['16b', '8h', '4s']:
                cases.append(f'{op} v{n}.{lanes}, v{m}.{lanes}, v{30-n}.{lanes}')
    for op in ['lsl', 'lsr', 'asr', 'ror']:
        for imm in (1, 2, 31, 32, 63):
            cases.append(f'{op} x{n}, x{30-n}, #{imm}')


def assemble(lines, *args):
    return subprocess.check_output(["llvm-mc", "-triple=aarch64", "-mattr=+sve", *args],
                                   input=("\n".join(lines)+"\n").encode())


def words(lines):
    raw = re.findall(r"^\s*(\w+)\s+[^\n]*// encoding: \[([^\]]+)\]", assemble(lines, "-show-encoding").decode(), re.M)
    if len(raw) != len(lines):
        raise ValueError("incomplete assembly")
    return [(name, bytes(int(b, 16) for b in code.split(","))) for name, code in raw]


def verify(path):
    rows = re.findall(r"^ *([0-9a-f]+):\s+((?:[0-9a-f]{2} ){4})\s+(.+)$", path.read_text(), re.M)
    if len(rows) != len(cases) or any(text.startswith(".") for _, _, text in rows):
        raise ValueError(f"{path}: expected {len(cases)} decoded instructions, got {len(rows)} rows")
    emitted = words([text for _, _, text in rows])
    for i, ((address, raw, text), expected) in enumerate(zip(rows, words(cases))):
        if cases[i].startswith("dupm ") and text.split()[0] != expected[0]:
            raise ValueError((path, i, expected[0], text))
        if int(address, 16) != 4*i or bytes.fromhex(raw) != expected[1] or emitted[i] != expected:
            raise ValueError((path, i, cases[i], text))
    print(path, len(rows), "ARM64 instructions reassembled")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.stdout.buffer.write(assemble(cases, "-filetype=obj"))
    for arg in sys.argv[1:]:
        verify(Path(arg))
