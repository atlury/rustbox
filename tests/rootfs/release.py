"""Compare staged Linux release archives with the tested newc boot images."""
import gzip
import hashlib
import os
import posixpath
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


def members(path=None, *, fileobj=None):
    result = {}
    with tarfile.open(path, fileobj=fileobj) as archive:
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


def check_install(root, archive):
    """Use an independent installation of the same Cargo profile as the oracle."""
    files = members(archive)
    assert files
    for path in root.rglob("*"):
        name = str(path.relative_to(root))
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        assert name in files, name
        expected, data = files.pop(name)
        if stat.S_ISLNK(mode):
            assert stat.S_ISLNK(expected) and os.readlink(path).encode() == data, name
        else:
            assert stat.S_ISREG(mode) and expected == mode and path.read_bytes() == data, name
    assert not files, list(files)
    print(archive.name, "matched", root)


def layout(base):
    # Only direct links are installed, including init and the sbin aliases.
    entries = {}
    for name, (mode, data) in base.items():
        if stat.S_ISLNK(mode):
            path = "usr/bin/" + posixpath.basename(data.decode())
            assert posixpath.relpath(path, posixpath.dirname(name)).encode() == data, (name, data)
            assert path in base, (name, path)
            dest = base[path][0]
            assert stat.S_ISREG(dest) and dest & 0o111, (name, path)
            entries[name] = data
        else:
            assert name.startswith("usr/bin/") and stat.S_ISREG(mode) and mode & 0o111, name
            entries[name] = mode
    assert entries["init"] == b"usr/bin/rust-init"
    assert entries["sbin/init"] == b"../usr/bin/rust-init"
    return entries


def check(root, arch, machine):
    kernel = members(root / f"linux-6.12.0-{arch}.tar.gz")
    modules = {k for k in kernel if k.endswith(".ko")}
    assert {Path(n).stem for n in modules} == {"brd", "dummy", "fat", "vfat", "msdos"}
    assert len(modules) == 5
    release = {}
    for profile, extended in [("full", "rootfs"), ("compact", "smallroot")]:
        base = members(root / f"rustbox-{profile}-{arch}.tar.gz")
        stage = members(root / f"rustbox-{extended}-{arch}.tar.gz")
        release[profile] = layout(base)
        commands = {k: v for k, v in base.items() if k.startswith("usr/bin/")}
        sizes = {k.removeprefix("usr/bin/"): len(data) for k, (mode, data) in commands.items()
                 if stat.S_ISREG(mode)}
        links = sum(stat.S_ISLNK(mode) and target == b"rustbox-archive"
                    for mode, target in commands.values())
        assert links == 33
        print(arch, profile, len(commands), "bin entries,", len(sizes), "executables,",
              sum(sizes.values()), "bytes, PID 1", sizes["rust-init"], "archive", sizes["rustbox-archive"])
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
    full = release["full"].copy()
    assert full.pop("usr/bin/objdump") == (stat.S_IFREG | 0o755)
    assert full == release["compact"]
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
    return release


def check_toolchain(root, arch, machine):
    headers = members(root / f"linux-6.12.0-uapi-{arch}.tar.gz")
    oracle = (root / arch / "uapi.sha256").read_text()
    tools = members(root / f"gcc-14.2.0-binutils-2.42-{arch}.tar.gz")
    manifest = tools.pop("SHA256SUMS")[1].decode()
    for tree, sums in [(headers, oracle), (tools, manifest)]:
        expected = {}
        for row in sums.splitlines():
            digest, name = row.split("  ", 1)
            assert name not in expected
            expected[name] = digest
        assert all(stat.S_ISREG(mode) for mode, _ in tree.values())
        assert {k: hashlib.sha256(v[1]).hexdigest() for k, v in tree.items()} == expected
    assert headers["usr/include/linux/limits.h"][1]
    assert all(n.startswith("usr/include/") and n.endswith(".h") for n in headers)
    target = tools["target"][1].decode().strip()
    assert target.startswith(arch + "-") and target.endswith("-linux-gnu")
    for lib in ("libgcc.a", "libgcc_eh.a"):
        assert tools[f"gcc/usr/local/lib/gcc/{target}/14.2.0/{lib}"][1].startswith(b"!<arch>\n")
    binaries = ["gcc/usr/local/bin/gcc", f"gcc/usr/local/libexec/gcc/{target}/14.2.0/cc1"]
    for name in "as ld ar nm objcopy objdump strip readelf ranlib".split():
        binaries.append("binutils/usr/local/bin/" + name)
    for path in binaries:
        mode, data = tools[path]
        assert mode & 0o111 and data[:6] == b"\x7fELF\x02\x01", path
        assert int.from_bytes(data[18:20], "little") == machine, path
    print(arch, len(headers), "Linux headers and", len(tools), "toolchain files matched")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--compare-install":
        check_install(Path(sys.argv[2]), Path(sys.argv[3]))
        sys.exit(0)
    if sys.argv[2:] not in ([], ["--toolchain"]):
        raise SystemExit("usage: release.py DIR [--toolchain]")
    layouts = {}
    for arch, machine in [("aarch64", 183), ("x86_64", 62)]:
        layouts[arch] = check(Path(sys.argv[1]), arch, machine)
        if sys.argv[2:]:
            check_toolchain(Path(sys.argv[1]), arch, machine)
    assert layouts["aarch64"] == layouts["x86_64"]
    print("Both architectures matched all command modes and link targets")
