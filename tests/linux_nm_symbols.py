# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the installed nm on equal-key local symbols and full-width ELF values."""

from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()


def output(*args):
    run = subprocess.run([binary, "nm", *args, obj], capture_output=True, check=True)
    assert not run.stderr, run.stderr
    return run.stdout.splitlines()


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    obj = root / "combined.o"
    inputs = []
    for name, section in [("first", ".data"), ("second", ".bss")]:
        source = root / (name + ".s")
        source.write_text(f"{section}\n.local tied\ntied: .zero 4\n")
        if not inputs:
            with source.open("a") as asm:
                asm.write(".globl maximum\n.set maximum, 0xffffffffffffffff\n")
        part = source.with_suffix(".o")
        subprocess.run(["as", "-o", part, source], check=True)
        inputs.append(part)
    subprocess.run(["ld", "-r", "-o", obj, *inputs], check=True)
    # ELF file order determines which equal-key symbol is printed first.
    def ties(flags):
        return [r for r in output("-P", *flags) if r.startswith(b"tied ")]
    original = ties(["-p"])
    assert sorted(original) == [b"tied b 0 0", b"tied d 0 0"], original
    for flags in [[], ["-n"], ["-r"], ["-nr"]]:
        assert ties(flags) == original, flags
    assert ties(["-pr"]) == list(reversed(original))
    for radix, spec in [("x", "x"), ("o", "o"), ("d", "d")]:
        value = format(2**64 - 1, spec).encode()
        assert b"maximum A " + value + b" 0" in output("-P", "-t", radix)
