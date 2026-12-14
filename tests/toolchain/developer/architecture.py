"""Check Linux ELF inputs against the requested target before staging or boot."""
from pathlib import Path
import sys


def check_elf(arch, name, data, *, executable=False):
    machine = {"aarch64": 183, "x86_64": 62}.get(arch)
    if (not machine or len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01"
            or int.from_bytes(data[18:20], "little") != machine
            or (executable and int.from_bytes(data[16:18], "little") not in (2, 3))):
        sys.exit(f"{name}: expected {arch} ELF64" + (" executable" if executable else ""))


if __name__ == "__main__":
    target, directory, *tools = sys.argv[1:]
    for tool in tools:
        path = Path(directory) / tool
        with path.open("rb") as f:
            check_elf(target.split("-")[0], path, f.read(64), executable=True)
