"""Run on native Linux with independent GNU binutils, cc and staged Rustbox."""
import os
import platform
import resource
import subprocess as sp
import sys
import tempfile
from pathlib import Path

if not __debug__:
    sys.exit("assertions required")
tools = Path(sys.argv[1]).resolve()
os.environ["LC_ALL"] = "C"

def run(*args, ref=False, ok=True, cwd=None, data=b""):
    cmd = list(args)
    if not ref:
        cmd[0] = tools / cmd[0]
    p = sp.run(cmd, cwd=cwd, input=data, capture_output=True, timeout=60)
    assert (p.returncode == 0) if ok else (p.returncode > 0), (cmd, p.returncode, p.stderr)
    return p.stdout

with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    source = b'__attribute__((section(".gnu.glibc-stub.demo"))) int stub; int kept = 2;'
    run("cc", "-c", "-x", "c", "-", "-o", "unit.o", ref=True, data=source)
    obj = Path("unit.o").read_bytes()
    long = "name with spaces and many bytes.o"
    Path(long).write_bytes(obj)
    for reference, name in [(True, "ref.a"), (False, "box.a")]:
        run("ar", "cq", name, "unit.o", long, ref=reference)
        run("ar", "cq", name, "unit.o", ref=reference)
    assert Path("ref.a").read_bytes() == Path("box.a").read_bytes()
    assert run("ar", "t", "box.a").splitlines() == [b"unit.o", long.encode(), b"unit.o"]
    Path("dest").mkdir()
    run("ar", "x", "../box.a", cwd="dest", ok=False)
    assert not list(Path("dest").iterdir())
    run("ar", "cq", "extract.a", "unit.o", long)
    run("ar", "x", "../extract.a", long, cwd="dest")
    assert Path("dest", long).read_bytes() == obj and not Path("dest/unit.o").exists()
    Path("dest/unit.o").write_bytes(b"keep")
    run("ar", "x", "../extract.a", cwd="dest", ok=False)
    assert Path("dest/unit.o").read_bytes() == b"keep"
    Path("dest/unit.o").unlink()
    Path("dest/unit.o").symlink_to("../unit.o")
    run("ar", "x", "../extract.a", "unit.o", cwd="dest", ok=False)
    assert Path("unit.o").read_bytes() == obj and Path("dest/unit.o").is_symlink()
    Path("dest/unit.o").unlink()
    Path("dest", long).unlink()
    raw = Path("extract.a").read_bytes()
    Path("broken.a").write_bytes(raw[:-8])
    run("ar", "x", "../broken.a", cwd="dest", ok=False)
    assert not list(Path("dest").iterdir())
    run("ar", "x", "../extract.a", cwd="dest")
    assert all(Path("dest", path).read_bytes() == obj for path in ["unit.o", long])

    def stubs(reference):
        lines = run("objdump", "-h", "unit.o", ref=reference).splitlines()
        return [line.split()[1] for line in lines if b".gnu.glibc-stub." in line]

    assert stubs(False) == stubs(True) == [b".gnu.glibc-stub.demo"]
    run("cc", "-shared", "-nostdlib", "unit.o", "-o", "unit.so", ref=True)
    for path in ("unit.o", "unit.so"):
        def header(reference):
            data = run("objdump", "-f", path, ref=reference)
            return (data.split(b"file format ")[1].splitlines()[0],
                    data.split(b"start address ")[1].splitlines()[0])
        assert header(False) == header(True)
        def rows(reference):
            lines = run("objdump", "-h", path, ref=reference).splitlines()
            return [row[1:] for line in lines if (row := line.split()) and row[0].isdigit()]
        assert rows(False) == rows(True), (path, rows(False), rows(True))
    Path("drop").write_bytes(b"-R .gnu.glibc-stub.demo\n")
    run("objcopy", "@drop", "unit.o", "clean.o")
    run("objcopy", "-R", ".gnu.glibc-stub.demo", "unit.o", "direct.o")
    assert Path("clean.o").read_bytes() == Path("direct.o").read_bytes()
    assert b".gnu.glibc-stub." not in run("readelf", "-SW", "clean.o", ref=True)
    assert b"kept" in run("nm", "clean.o", ref=True)
    for invalid in [b"@drop", b"-R", b"-R .text extra", b"-R *", b"-R x\x00", b"x" * 1048577]:
        Path("drop").write_bytes(invalid)
        Path("saved").write_bytes(b"original")
        run("objcopy", "@drop", "unit.o", "saved", ok=False)
        assert Path("saved").read_bytes() == b"original"
    arch = platform.machine()
    kind = "0xc0000000" if arch == "aarch64" else "0xc0008002"
    note = f""".section .note.gnu.property,"a",%note
.p2align 3
.long 4,16,5
.asciz "GNU"
.long {kind},4,3,0
"""
    run("cc", "-c", "-x", "assembler", "-", "-o", "note.o", ref=True, data=note.encode())
    for ref in [True, False]:
        notes = run("readelf", "-nW", "note.o", ref=ref)
        assert notes.count(b"NT_GNU_PROPERTY_TYPE_0") == 1
        if arch == "aarch64":
            assert b"BTI" in notes and b"PAC" in notes
            asm = b".global foo\n.type foo,%function\n.variant_pcs foo\nfoo: ret\n.global bar\nbar: b foo\n"
            run("cc", "-shared", "-nostdlib", "-x", "assembler", "-", "-o", "pcs.so", ref=True, data=asm)
            assert b"AARCH64_VARIANT_PCS" in run("readelf", "-dW", "pcs.so", ref=ref)
    print("archive append and extraction, section lists, objcopy response files and ELF probes passed")
    for root in ["left", "right"]:
        Path(root).mkdir()
    paths = [Path(("left", "right")[i % 2], f"{i}.os") for i in range(2048)]
    for path in paths:
        path.touch()
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, hard))
        run("rm", *paths)
        objects = ["unit.o", "unit.so"] * 1024
        sections = run("objdump", "-h", *objects)
        assert sections == run("objdump", "-h", "unit.o", "unit.so") * 1024
        run("objdump", "-h", *objects[:31], "absent", ok=False)
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    assert not any(p.exists() for p in paths)
    print("2048 removals and 2048 ordered ELF reports with a 32-descriptor soft limit")
