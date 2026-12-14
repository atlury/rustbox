"""Check clean full and compact release trees produced by engines/README.md."""
import os
import re
import subprocess
import sys
from pathlib import Path


def sections(path):
    output = subprocess.check_output(
        [os.environ.get("READELF", "readelf"), "-WS", path], text=True
    )
    rows = re.findall(r"\]\s+(\.\S+)\s+\S+\s+\w+\s+\w+\s+([\da-fA-F]+)\s", output)
    sizes = {name: int(size, 16) for name, size in rows}
    if not sizes.get(".text") or ".symtab" in sizes:
        raise SystemExit(f"{path} needs a stripped ELF with a text section")
    return sizes


def measure(root):
    names = {}
    for profile in ("full", "compact"):
        directory = root / profile / "usr/bin"
        files = list(directory.iterdir())
        names[profile] = {p.name for p in files}
        sizes = {p.name: p.stat().st_size for p in files if not p.is_symlink() and p.is_file()}
        print(root.name, profile, sum(sizes.values()), "bytes across", len(sizes),
              "executables including rust-init", sizes["rust-init"])
        sections(directory / "rust-init")
        if profile == "full":
            rela = sections(directory / "objdump").get(".rela.dyn", 0)
            print("objdump", sizes["objdump"], "bytes including .rela.dyn", rela)
            if sizes["objdump"] >= 750 * 1024 or rela >= 8192:
                raise SystemExit(f"{root.name} objdump exceeded its size budget")
    if names["full"] - {"objdump"} != names["compact"]:
        raise SystemExit(f"{root.name} unexpected full/compact command difference")


for arch in ("aarch64", "x86_64"):
    measure(Path(sys.argv[1]) / arch)
