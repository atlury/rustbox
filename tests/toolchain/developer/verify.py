"""Compare a local developer archive against the selected release and bootstrap inputs."""
from pathlib import Path
import hashlib
import stat
import sys
import tarfile

from architecture import check_elf

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "rootfs"))
from release import members

if not __debug__:
    sys.exit("enable Python assertions")
arch, release, seed, math, archive, *objtool = sys.argv[1:]
compiler = None
if len(objtool) >= 2 and objtool[-2] == "--gcc":
    compiler = Path(objtool.pop())
    objtool.pop()
native = None
if len(objtool) >= 2 and objtool[-2] == "--binutils":
    native = Path(objtool.pop()) / "tools"
    objtool.pop()
assert not objtool or (arch == "x86_64" and len(objtool) == 1)
assert arch in ("aarch64", "x86_64")
release = Path(release)
want = members(release / f"rustbox-rootfs-{arch}.tar.gz")
tools = members(release / f"gcc-14.2.0-binutils-2.42-{arch}.tar.gz")
for name, entry in tools.items():
    if name.startswith("binutils/usr/local/") or (not compiler and name.startswith("gcc/usr/local/")):
        want[name.split("/", 1)[1]] = entry
triple = tools["target"][1].decode().strip()
assert triple.startswith(arch + "-"), triple
if compiler:
    gcc = members(compiler / "gcc-out.tar.gz")
    assert all(p.startswith("usr/local/") and p not in want for p in gcc)
    assert f"usr/local/libexec/gcc/{triple}/14.2.0/cc1plus" in gcc
    sums = [f"{hashlib.sha256(data).hexdigest()}  {path}"
            for path, (mode, data) in sorted(gcc.items()) if stat.S_ISREG(mode)]
    assert sums == (compiler / "gcc.sha256").read_text().splitlines()
    want.update(gcc)
else:
    want.pop(f"usr/local/lib/gcc/{triple}/14.2.0/include-fixed/pthread.h", None)
want.update(members(release / f"linux-6.12.0-uapi-{arch}.tar.gz"))
for name, entry in members(release / f"glibc-2.39-{arch}-sysroot.tar.gz").items():
    if name.startswith(("usr/include/", "usr/lib64/", "lib64/", "lib/ld-linux-")) or name == "usr/bin/ld.so" or (name == "sbin/ldconfig" and name not in want):
        want[name] = entry


def external(src, dst):
    assert src.is_file()
    want[dst] = src.stat().st_mode, src.read_bytes()


if native:
    for tool in "as ld ld.bfd ar nm objdump objcopy strip readelf".split():
        for prefix in ("usr/local/bin", f"usr/local/{triple}/bin"):
            dest = f"{prefix}/{tool}"
            assert dest in want, dest
            external(native / ("ld" if tool == "ld.bfd" else tool), dest)

for tool in ("usr/bin/bash", "usr/bin/make"):
    external(Path(seed) / tool, tool)
source = f"lib/{arch}-linux-gnu"
external(Path(seed) / source / "libtinfo.so.6", "lib64/libtinfo.so.6")
links = {"bin": "usr/bin", "usr/bin/sh": "bash", "usr/bin/cc": "gcc", "usr/lib": "lib64",
         "lib64/libgcc_s.so.1": "../usr/local/lib64/libgcc_s.so.1"}
for alias in ("bin/mount", "bin/umount"):
    if alias in want:
        mode, dest = want.pop(alias)
        assert stat.S_ISLNK(mode) and dest == b"../usr/bin/rustbox-primitives"
for tool, dispatcher, fallback in (("ldconfig", "rustbox-primitives", "../../sbin/ldconfig"),
                               ("addr2line", "rustbox-elf", "../local/bin/addr2line")):
    name = "usr/bin/" + tool
    if name in want:
        assert stat.S_ISLNK(want[name][0]) and want[name][1].decode() == dispatcher
    else:
        links[name] = fallback
for tool in ("gcc", "cpp", "as", "ld"):
    links[f"usr/bin/{tool}"] = f"../local/bin/{tool}"
if compiler:
    links["lib64/libstdc++.so.6"] = "../usr/local/lib64/libstdc++.so.6"
    for tool in ("g++", "c++"):
        links[f"usr/bin/{tool}"] = f"../local/bin/{tool}"
if objtool:
    elf = Path(objtool[0])
    for header in ("libelf.h", "gelf.h"):
        external(elf / "include" / header, f"usr/include/{header}")
    external(elf / "lib/libelf.so.1", "lib64/libelf.so.1")
    links["usr/lib64/libelf.so"] = "../../lib64/libelf.so.1"
for lib in ("libgmp.so.10", "libmpfr.so.6", "libmpc.so.3"):
    rebuilt = Path(math) / source / lib
    assert rebuilt.read_bytes() != (Path(seed) / source / lib).read_bytes(), lib
    external(rebuilt, f"opt/math/lib/{lib}")
    links[f"lib64/{lib}"] = f"../opt/math/lib/{lib}"
actual = members(archive)
assert actual.keys() == want.keys() | links.keys(), (actual.keys() ^ (want.keys() | links.keys()))
for name, (mode, content) in want.items():
    other, data = actual[name]
    if stat.S_ISLNK(mode):
        assert stat.S_ISLNK(other), name
    else:
        assert mode == other, (name, oct(mode), oct(other))
    if data.startswith(b"\x7fELF"):
        check_elf(arch, name, data)
    assert data == content, name
for name, dest in links.items():
    mode, data = actual[name]
    assert stat.S_ISLNK(mode) and data.decode() == dest, name
with tarfile.open(archive) as tar:
    entries = list(tar)
    size = sum(x.size for x in entries if x.isfile())
    shared = sum(len(actual[x.name.removeprefix("./")][1]) for x in entries if x.islnk())
    assert shared > 0
print(arch, len(actual), "files and links matched,", size, "regular bytes,", shared, "bytes shared via hard links")
