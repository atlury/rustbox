"""Compare staged Linux release archives with the tested newc boot images."""
import gzip
import hashlib
from pathlib import Path
import stat
import sys
import tarfile

if not __debug__:
    raise SystemExit("run with Python assertions enabled")


def newc(data):
    entries = {}
    pos = 0
    while True:
        header = data[pos:pos + 110]
        assert len(header) == 110 and header[:6] == b"070701"
        mode = int(header[14:22], 16)
        size = int(header[54:62], 16)
        length = int(header[94:102], 16)
        pos += 110
        name = data[pos:pos + length]
        assert len(name) == length and name.endswith(b"\0") and name.count(b"\0") == 1
        name = name[:-1].decode()
        pos = (pos + length + 3) & ~3
        assert pos + size <= len(data)
        if name == "TRAILER!!!":
            assert not size and not any(data[pos:])
            return entries
        assert name not in entries, name
        entries[name] = mode, data[pos:pos + size]
        pos = (pos + size + 3) & ~3


def members(path):
    result = {}
    with tarfile.open(path) as archive:
        for item in archive:
            name = item.name.removeprefix("./")
            if item.isdir():
                continue
            assert name not in result, name
            if item.issym():
                result[name] = stat.S_IFLNK | item.mode, item.linkname.encode()
            else:
                assert item.isfile() or item.islnk(), name
                result[name] = stat.S_IFREG | item.mode, archive.extractfile(item).read()
    return result


def check(root, arch, machine):
    kernel = members(root / f"linux-6.12.0-{arch}.tar.gz")
    modules = {k for k in kernel if k.endswith(".ko")}
    assert {Path(n).stem for n in modules} == {"brd", "dummy", "fat", "vfat", "msdos"}
    assert len(modules) == 5
    release = {}
    for profile, extended in [("full", "rootfs"), ("compact", "smallroot")]:
        base = members(root / f"rustbox-{profile}-{arch}.tar.gz")
        stage = members(root / f"rustbox-{extended}-{arch}.tar.gz")
        release[profile] = base
        assert stage.keys() - base.keys() == {
            "usr/bin/zpk", "etc/apk/protected_paths.d/10-rustbox-services.list"
        }
        assert all(stage[k] == v for k, v in base.items())
        boot = newc(gzip.decompress(kernel[profile + ".cpio.gz"][1]))
        for name in modules | {"lib/modules/6.12.0/modules.dep"}:
            assert kernel[name][1] == boot[name][1], name
        for name, (mode, data) in stage.items():
            # Darwin symlinks can carry 0755. Linux creates them with 0777.
            expected_mode = stat.S_IFLNK | 0o777 if stat.S_ISLNK(mode) else mode
            assert boot[name] == (expected_mode, data), (name, mode, boot[name][0])
            if name.startswith("usr/bin/") and stat.S_ISREG(mode):
                assert mode & 0o111 and data[:6] == b"\x7fELF\x02\x01"
                assert int.from_bytes(data[18:20], "little") == machine, name
        print(arch, profile, len(stage), "entries matched, including modes, links and ELF machine")
    assert release["full"].keys() - release["compact"].keys() == {"usr/bin/objdump"}
    assert release["compact"].keys() <= release["full"].keys()
    libc = members(root / f"glibc-2.39-{arch}-sysroot.tar.gz")
    manifest = root / arch
    expected = {}
    for line in (manifest / "sysroot.sha256").read_text().splitlines():
        digest, name = line.split("  ", 1)
        expected[name.removeprefix("./")] = digest
    for line in (manifest / "symlinks.txt").read_text().splitlines():
        name, target = line.split(" ", 1)
        expected[name.removeprefix("./")] = "link " + target
    actual = {k: ("link " + b.decode() if stat.S_ISLNK(m) else hashlib.sha256(b).hexdigest())
              for k, (m, b) in libc.items()}
    assert actual == expected
    print(arch, len(actual), "glibc files and links matched")


for arch, machine in [("aarch64", 183), ("x86_64", 62)]:
    check(Path(sys.argv[1]), arch, machine)
