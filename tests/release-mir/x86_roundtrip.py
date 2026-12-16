"""Assemble arithmetic cases and replay objdump -d output through LLVM."""
import re
import subprocess
import sys
from pathlib import Path

cases = []
for suffix, regs in zip(("b", "w", "d", ""), ("al cl dl bl spl bpl sil dil", "ax cx dx bx sp bp si di",
             "eax ecx edx ebx esp ebp esi edi", "rax rcx rdx rbx rsp rbp rsi rdi")):
    names = regs.split() + [f"r{i}{suffix}" for i in range(8, 16)]
    for op in ("add", "sub", "xor", "and", "or", "cmp", "adc", "sbb"):
        cases.extend(f"{op} {a}, {b}" for a in names for b in names)
for scale in (1, 2, 4, 8):
    for disp in (-65536, -129, -128, -1, 0, 1, 127, 128, 65536):
        for base in ("rax", "rbp", "r12", "r13"):
            cases.append(f"add r9, qword ptr [{base}+r10*{scale}+{disp}]")
for size, n in (("xmm", 16), ("ymm", 16), ("zmm", 32)):
    for i in range(n):
        for op in ("vaddps", "vmulps", "vsubpd", "vdivpd"):
            for mask in (("", "{k1}", "{k7}{z}") if n == 32 else ("",)):
                cases.append(f"{op} {size}{i}{mask}, {size}{n-1-i}, {size}{(i+3)%n}")


def assemble(lines, option):
    return subprocess.check_output(["llvm-mc", "-triple=x86_64", "-x86-asm-syntax=intel", option],
                                   input=("\n".join(lines)+"\n").encode())


def encodings(lines):
    codes = re.findall(rb"# encoding: \[([^\]]+)\]", assemble(lines, "-show-encoding"))
    if len(codes) != len(lines):
        raise ValueError("incomplete assembly")
    return [bytes(int(x, 16) for x in row.split(b",")) for row in codes]


def verify(path):
    rows = re.findall(r"^ *([0-9a-f]+):[ \t]+((?:[0-9a-f]{2} )+)[ \t]+(.+)$", path.read_text(), re.M)
    if len(rows) != len(cases):
        raise ValueError((path, len(rows), len(cases)))
    rebuilt = encodings([text for _, _, text in rows])
    offset = 0
    for i, ((address, raw, text), code) in enumerate(zip(rows, encodings(cases))):
        if int(address, 16) != offset or bytes.fromhex(raw) != code or rebuilt[i] != code:
            raise ValueError((path, i, cases[i], text))
        offset += len(code)
    print(path, len(rows), "x86 instructions reassembled")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.stdout.buffer.write(assemble(cases, "-filetype=obj"))
    for arg in sys.argv[1:]:
        verify(Path(arg))
