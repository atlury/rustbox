"""Read the products of a stopped developer guest or isolated builder."""
import hashlib
import io
from pathlib import Path
import re
import stat
import sys
import tarfile


def dependencies(files, base):
    # ELF modinfo contains the direct edges. modules.dep must contain each
    # transitive provider once in reverse loading order.
    modules = {p[len(base)+1:]: b for p, b in files.items() if p.endswith(".ko")}
    order = files[base + "/modules.order"].decode().splitlines()
    assert len(order) == len(modules) and set(order) == modules.keys()
    by_name = {Path(p).stem.replace("-", "_"): p for p in modules}
    direct = {}
    for path, data in modules.items():
        names, = re.findall(rb"\0depends=([^\0]*)\0", data)
        direct[path] = {by_name[n] for n in names.decode().split(",") if n}
    rows = files[base + "/modules.dep"].decode().splitlines()
    assert len(rows) == len(order)
    seen = set()
    for row in rows:
        path, deps = row.split(":")
        needed = {path}
        chain = [path, *deps.split()]
        assert len(set(chain)) == len(chain), row
        for item in chain:
            assert item in needed, row
            needed.remove(item)
            needed.update(direct[item])
        assert not needed and path not in seen, row
        seen.add(path)
    assert seen == modules.keys()


def sysroot(arch, log, data, output, release, interpreter):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "rootfs"))
    from release import members
    digest = hashlib.sha256((interpreter / "python3").read_bytes()).hexdigest()
    assert f"{digest}  python3" in log.splitlines()
    for line in ("Python-3.14.7.tgz: OK", "glibc-2.39.tar.xz: OK",
                 "dynamic and static pthread and thread-local storage checks passed",
                 "installed glibc header, linker script, dynamic and static checks passed"):
        assert log.splitlines().count(line) == 1, line
    assert re.findall(r"^PASS: (.*)$", log, re.M) == [
        "string/tst-strlen", "malloc/tst-malloc", "stdlib/tst-bsearch", "stdlib/tst-strtod",
        "stdio-common/tst-printf", "nptl/tst-mutex1", "nptl/tst-once1", "elf/tst-tls1"]
    archive = f"glibc-2.39-{arch}-sysroot.tar.gz"
    before = members(release / archive)
    after = members(fileobj=io.BytesIO(data))
    assert before.keys() == after.keys(), before.keys() ^ after.keys()
    sums, links = [], []
    for name, (mode, content) in sorted(after.items()):
        prev, old = before[name]
        if stat.S_ISLNK(mode):
            assert stat.S_ISLNK(prev) and old == content, name
            links.append(f"./{name} {content.decode()}")
        else:
            assert prev == mode, name
            if name.startswith("usr/include/"):
                assert old == content, name
            assert old.startswith(b"\x7fELF") == content.startswith(b"\x7fELF"), name
            if content.startswith(b"\x7fELF"):
                assert content[:6] == b"\x7fELF\x02\x01"
                assert int.from_bytes(content[18:20], "little") == {"aarch64": 183, "x86_64": 62}[arch]
            sums.append(f"{hashlib.sha256(content).hexdigest()}  ./{name}")
    assert sums == sorted(re.findall(r"^[0-9a-f]{64}  \./.+$", log, re.M), key=lambda x: x[66:])
    output.mkdir()
    (output / archive).write_bytes(data)
    (output / arch).mkdir()
    for name, lines in (("symlinks.txt", links), ("sysroot.sha256", sums)):
        (output / arch / name).write_text("\n".join(lines) + "\n")
    print(arch, len(sums), "guest file hashes and", len(links), "link targets matched")


def compiler(arch, machine, log, data, output, name, previous, bootstrap):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "rootfs"))
    from release import members
    target = {"aarch64": "aarch64-unknown-linux-gnu", "x86_64": "x86_64-pc-linux-gnu"}[arch]
    lines = log.splitlines()
    marks = [line for line in lines if line.startswith("GCC_BOOTSTRAP_")]
    if bootstrap:
        assert previous and len(marks) == 2 and marks[0] == "GCC_BOOTSTRAP_REQUEST"
        assert lines.count("Comparing stages 2 and 3") == lines.count("Comparison successful.") == 1
        count, = re.findall(r"^GCC_BOOTSTRAP_PASS +([0-9]+)$", marks[1])
        count = int(count)
        assert count >= 500
        print(arch, count, "matching stage 2 and 3 compiler objects")
    else:
        assert not marks
    if previous:
        manifest = (previous / "gcc.sha256").read_bytes()
        digest = hashlib.sha256(manifest).hexdigest()
        assert manifest and lines.count(f"{digest}  gcc.sha256") == 1
        assert lines.count("GCC_REPLAY_PASS") == 1 and "GCC_SEED_PASS" not in lines
        stage = "GCC_NATIVE_BUILD"
    else:
        assert "GCC_REPLAY_PASS" not in lines and "GCC_NATIVE_BUILD" not in lines
        stage = "GCC_SEED_PASS"
    for line in ("PTHREAD_INIT_PASS", stage, "GCC_BUILD", "GCC_INSTALL", "GCC_CXX_PASS",
                 "gcc-14.2.0.tar.xz: OK", "gmp-6.3.0.tar.xz: OK", "mpfr-4.1.0.tar.bz2: OK",
                 "mpc-1.2.1.tar.gz: OK", f"installed compiler and runtime passed for {target}"):
        assert lines.count(line) == 1, line
    files = members(fileobj=io.BytesIO(data))
    sums = []
    for path, (mode, content) in sorted(files.items()):
        assert path.startswith("usr/local/") and ".." not in Path(path).parts, path
        if stat.S_ISLNK(mode):
            dest = content.decode()
            assert "/" not in dest and str(Path(path).with_name(dest)) in files, path
            continue
        if content.startswith(b"\x7fELF"):
            assert content[:6] == b"\x7fELF\x02\x01" and int.from_bytes(content[18:20], "little") == machine
        sums.append(f"{hashlib.sha256(content).hexdigest()}  {path}")
    assert sums == sorted(re.findall(r"^[0-9a-f]{64}  usr/local/.+$", log, re.M), key=lambda x: x[66:])
    if previous:
        before = members(previous / name)
        assert files.keys() == before.keys(), files.keys() ^ before.keys()
        old = []
        for path, (mode, content) in sorted(before.items()):
            assert mode == files[path][0], path
            if stat.S_ISLNK(mode):
                assert content == files[path][1], path
            else:
                old.append(f"{hashlib.sha256(content).hexdigest()}  {path}")
        assert old == manifest.decode().splitlines()
        print(arch, sum(a == b for a, b in zip(old, sums)), "unchanged file hashes from previous GCC")
    for path in ("bin/gcc", "bin/g++", *(f"libexec/gcc/{target}/14.2.0/{cc}" for cc in ("cc1", "cc1plus"))):
        mode, content = files["usr/local/" + path]
        assert mode & 0o111 and content.startswith(b"\x7fELF")
    for path in ("lib64/libstdc++.a", "lib64/libstdc++.so.6", "include/c++/14.2.0/vector",
                 f"lib/gcc/{target}/14.2.0/libgcc.a"):
        assert files["usr/local/" + path][1], path
    output.mkdir()
    (output / name).write_bytes(data)
    (output / "gcc.sha256").write_text("\n".join(sums) + "\n")
    print(arch, len(sums), "compiler hashes matched,", len(files) - len(sums), "links")


def products(arch, run, output, *, from_archive=False, extended=False, glibc=None, previous=None, bootstrap=False):
    machine = {"aarch64": 183, "x86_64": 62}[arch]
    log = (run / "serial.log").read_text()
    if from_archive:
        kernel = "KBUILD_PRODUCTS_PASS" in log
    else:
        assert f"DEVELOPER_PASS {arch}-" in log and "DEVELOPER_FAIL" not in log
        assert "Unmount helper completed" in log and "reboot: Power down" in log
        kernel = "KERNEL_BUILD" in log
    tools = not from_archive and "BINUTILS_BUILD" in log
    python = not from_archive and "PYTHON_BUILD" in log
    assert bool(glibc) == ("GLIBC_BUILD" in log)
    gcc = not from_archive and "GCC_BUILD" in log.splitlines()
    assert sum((kernel, tools, python, gcc, bool(glibc))) <= 1
    assert kernel or not extended
    assert gcc or not previous
    if kernel:
        if arch == "x86_64" and not from_archive:
            assert "OBJTOOL_LIBELF_PASS" in log
            assert re.findall(r"^KERNEL_SOURCES_PASS (\d+)$", log, re.M) == ["86618"]
        device, length, name = "kernel", 64, "kernel-out.tar.gz"
        assert "KBUILD_PRODUCTS_PASS" in log and "KBUILD_PASS " in log
        base = "lib/modules/6.12.0"
        modules = ("drivers/block/brd", "drivers/net/dummy", "fs/fat/fat", "fs/fat/vfat", "fs/fat/msdos")
        if extended:
            modules += (
                "drivers/block/nbd", "drivers/net/macvlan", "drivers/net/macvtap",
                "drivers/net/tun", "drivers/net/tap", "drivers/net/veth",
                "drivers/net/virtio_net", "drivers/net/net_failover", "net/core/failover",
                "net/802/p8022", "net/802/psnap", "net/802/stp", "net/8021q/8021q",
                "net/llc/llc", "net/bridge/bridge", "lib/dim/dimlib", "fs/exfat/exfat",
                "fs/nls/nls_cp850", "fs/nls/nls_ascii", "fs/nls/nls_iso8859-15", "fs/nls/nls_utf8",
            )
        indexes = ("alias", "builtin", "builtin.modinfo", "dep", "order", "softdep", "symbols")
        names = {"kernel", "config"} | {f"{base}/kernel/{m}.ko" for m in modules}
        names.update(f"{base}/modules.{index}" for index in indexes)
    elif gcc:
        device, length, name = "gcc", 256, "gcc-out.tar.gz"
    elif glibc:
        device, length, name = "glibc", 64, "glibc-out.tar.gz"
    elif python:
        for line in ("Python-3.14.7.tgz: OK", "Makefile: OK", "config.c: OK",
                     "PYTHON_CONFIGURED", "PYTHON_GCC_PASS"):
            assert log.splitlines().count(line) == 1, line
        device, length, name = "python", 64, "python-out.tar.gz"
        names = {"python3"}
    elif tools:
        assert "verified --defsym test=start+16" in log and "BINUTILS_INSTALL_PASS" in log
        assert "binutils-2.42.tar.xz: OK" in log
        device, length, name = "binutils", 64, "binutils-out.tar.gz"
        names = {"tools/" + t for t in "as ld ar nm objdump objcopy strip readelf".split()}
    else:
        device, length, name = "math", 16, "math.tar.gz"
        assert re.findall(r"^MATH_INSTALLED (.+)$", log, re.M) == ["gmp-6.3.0", "mpfr-4.1.0", "mpc-1.2.1"]
        names = {f"lib/{arch}-linux-gnu/{x}" for x in ("libgmp.so.10", "libmpfr.so.6", "libmpc.so.3")}
    size, = re.findall(rf"^{device.upper()}_PASS ([0-9]+)$", log, re.M)
    digest, = re.findall(rf"^([a-f0-9]{{64}})  {re.escape(name)}$", log, re.M)
    assert 0 < int(size) < length << 20
    if from_archive:
        data = (run / name).read_bytes()
        assert len(data) == int(size)
    else:
        disk = (run / (device + ".raw")).read_bytes()
        assert len(disk) == length << 20 and not any(disk[int(size):])
        data = disk[:int(size)]
    assert hashlib.sha256(data).hexdigest() == digest
    if gcc:
        return compiler(arch, machine, log, data, output, name, previous, bootstrap)
    if glibc:
        return sysroot(arch, log, data, output, *glibc)
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for item in tar:
            if item.isdir():
                continue
            path = item.name.removeprefix("./")
            assert item.isfile() and path in names and path not in files, path
            blob = tar.extractfile(item).read()
            if not kernel or path.endswith(".ko"):
                assert blob[:6] == b"\x7fELF\x02\x01"
                kind = int.from_bytes(blob[16:18], "little")
                if tools or python:
                    assert kind in (2, 3) and item.mode & 0o111 == 0o111
                    assert f"{hashlib.sha256(blob).hexdigest()}  {path}" in log.splitlines()
                else:
                    assert kind == (1 if kernel else 3)
                assert int.from_bytes(blob[18:20], "little") == machine
            files[path] = blob
    assert files.keys() == names, files.keys() ^ names
    if kernel:
        dependencies(files, base)
        if extended:
            config = Path(__file__).resolve().parents[2] / "module-tools/extended.config"
            for line in config.read_text().splitlines():
                if line.startswith("CONFIG_"):
                    assert line.encode() in files["config"].splitlines(), line
        image = "arm64/boot/Image" if arch == "aarch64" else "x86/boot/bzImage"
        checks = {"kernel": "obj/arch/" + image, "config": "obj/.config"}
        checks.update({p: "root/" + p for p in names if p.endswith((".ko", "modules.dep"))})
        for path, source in checks.items():
            assert f"{hashlib.sha256(files[path]).hexdigest()}  {source}" in log.splitlines(), path
    output.mkdir()
    (output / name).write_bytes(data)
    for path, blob in sorted(files.items()):
        (output / path).parent.mkdir(parents=True, exist_ok=True)
        (output / path).write_bytes(blob)
        if tools or python:
            (output / path).chmod(0o755)
        print(hashlib.sha256(blob).hexdigest(), path, sep="  ")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("enable Python assertions")
    arch, run, output, *args = sys.argv[1:]
    assert (args in ([], ["--archive"], ["--extended"], ["--archive", "--extended"])
            or (len(args) == 3 and args[0] == "--glibc")
            or (len(args) == 2 and args[0] in ("--gcc", "--bootstrap")))
    products(arch, Path(run), Path(output), from_archive="--archive" in args,
             extended="--extended" in args,
             glibc=list(map(Path, args[1:])) if "--glibc" in args else None,
             previous=Path(args[1]) if args and args[0] in ("--gcc", "--bootstrap") else None,
             bootstrap="--bootstrap" in args)
