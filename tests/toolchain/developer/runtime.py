"""Measure musl references and versioned glibc imports without executing guest code."""
from pathlib import Path
import json
import os
import re
import subprocess as sp
import sys


def musl(link_map):
    # LLD prints each definition followed by indented referring object files.
    _, sep, table = link_map.read_text().partition("\nCross Reference Table\n")
    if not sep:
        sys.exit(f"missing cross-reference table in {link_map}")
    current = None
    symbols = set()
    for line in table.splitlines():
        if not line.strip():
            continue
        if line[0].isspace():
            if current and line.endswith(".rcgu.o"):
                symbols.add(current)
        else:
            current = line.split()[0] if "/libc.a(" in line else None
    if not symbols:
        sys.exit(f"no Rust object references to musl in {link_map}")
    return sorted(symbols)


def dynamic(path):
    text = sp.check_output([os.environ.get("READELF", "readelf"), "-W", "-l", "-d",
                            "--dyn-syms", path], text=True, env=dict(os.environ, LC_ALL="C"))
    # Include versioned copy relocations as well as undefined symbols.
    return dict(interpreter=re.findall(r"Requesting program interpreter: ([^\]]+)\]", text),
                needed=sorted(re.findall(r"\(NEEDED\).*?\[(.*?)\]", text)),
                imports=sorted(set(re.findall(r"^\s*\d+:.*?\s([^\s@]+@GLIBC_[0-9.]+)(?=\s|$)", text, re.M))))


if len(sys.argv) != 4:
    sys.exit("runtime.py DEVELOPER_ROOT STAGED_USR_BIN RELEASE_DIR")
root, stage, release = map(Path, sys.argv[1:])
tools = [root / "usr/bin" / name for name in ("bash", "make", "zpk")]
tools += [root / "usr/local/bin" / name for name in ("gcc", "as", "ld", "ar", "objcopy", "readelf")]
for name in ("cc1", "collect2"):
    tool, = root.glob("usr/local/libexec/gcc/*/*/" + name)
    tools.append(tool)
external = {p.name: dynamic(p) for p in tools}
if not all(external[n]["imports"] for n in ("bash", "make", "gcc", "cc1")):
    sys.exit("expected glibc developer image")
static = {}
for path in sorted(stage.iterdir()):
    if path.is_symlink():
        continue
    if path.read_bytes() != (release / path.name).read_bytes():
        sys.exit(f"map build differs from installed {path}")
    link_map, = (release / "deps").glob(path.name.replace("-", "_") + "-*.map")
    static[path.name] = musl(link_map)
if len(static) != 14:
    sys.exit("expected full installation")
print(json.dumps(dict(musl=static, developer=external), sort_keys=True, indent=2))
