"""Prepare independent fixtures, exercise Linux musl probes, verify their output."""
from pathlib import Path
import io, struct, subprocess as sp, sys, tarfile, tempfile

formats = ["gzip", "bzip2", "xz", "lz4", "zstd"]
cases = [("shared", f) for f in formats] + [("split", "zstd"), ("small", "xz")]
payload = bytes(range(256)) * 29 + b"kernel build\n" * 512

legacy = (payload * 600)[:(8 << 20) + 129]
magic = struct.pack("<I", 0x184c2102)

def reference(fmt, data, *opts):
    return sp.check_output([fmt, "-c", *opts], input=data, timeout=30)

def prepare():
    for fmt in formats:
        Path(fmt).write_bytes(reference(fmt, payload))
    Path("legacy").write_bytes(reference("lz4", legacy, "-l"))
    Path("sha").write_bytes(reference("xz", payload, "--check=sha256"))
    Path("linked").write_bytes(reference("lz4", payload * 6, "-B4", "-BD", "-BX"))
    for fmt, kind, name in [("gnu", tarfile.GNU_FORMAT, "a"*150),
                            ("pax", tarfile.PAX_FORMAT, "b"*150),
                            ("ustar", tarfile.USTAR_FORMAT, "raw-\udcff")]:
        with tarfile.open(fmt, "w", format=kind, encoding="utf-8", errors="surrogateescape") as t:
            for member in (name, "after"):
                entry = tarfile.TarInfo(member)
                entry.size = len(payload)
                t.addfile(entry, io.BytesIO(payload))
        Path(fmt+".names").write_bytes(name.encode("utf-8", "surrogateescape") + b"\0after\0")
    with tempfile.TemporaryDirectory() as work:
        for name in ("raw-x", "after"):
            Path(work, name).write_bytes(payload)
        data = sp.check_output(["cpio", "-o", "-H", "newc"], cwd=work, input=b"raw-x\nafter\n")
        assert data.startswith(b"070701") and data[110:116] == b"raw-x\0"
        Path("ascii").write_bytes(data)
        # Keep the newc name length and alignment, even on UTF-8-only hosts.
        Path("raw").write_bytes(data[:114] + b"\xff" + data[115:])

def run():
    for fmt in ["gnu", "pax", "ustar"]:
        got = sp.check_output(["./archive"], input=Path(fmt).read_bytes(), timeout=10)
        assert got == Path(fmt+".names").read_bytes(), (fmt, got)
    for file in ("old-gnu", "old-pax"):
        assert sp.check_output(["./archive"], input=Path(file).read_bytes()) == b"a"*150+b"\0after\0"
    for label in ("ascii", "raw", "old-newc"):
        got = sp.check_output(["./archive", "cpio"], input=Path(label).read_bytes(), timeout=10)
        print("cpio_reader", label, repr(got))
        if label == "ascii":
            assert got == b"raw-x\0after\0"
        else:
            assert got == b""
    print("ferrotape GNU, PAX and raw ustar passed")
    # Reproduce the archived 8 MiB framing with upstream block operations.
    frame = Path("legacy").read_bytes()
    assert frame.startswith(magic)
    unsupported = sp.run(["./shared", "lz4", "d"], input=frame, capture_output=True)
    assert unsupported.returncode == 1 and unsupported.stderr == b"decode\n"
    pos = len(magic)
    with Path("out/legacy").open("wb") as out:
        out.write(magic)
        for i in range(0, len(legacy), 8 << 20):
            chunk = legacy[i:i+(8 << 20)]
            n, = struct.unpack_from("<I", frame, pos)
            pos += 4
            assert sp.check_output(["./archive", "unblock"], input=frame[pos:pos+n]) == chunk
            pos += n
            packed = sp.check_output(["./archive", "block"], input=chunk)
            out.write(struct.pack("<I", len(packed)) + packed)
    assert pos == len(frame)
    print("legacy LZ4 blocks passed")
    for binary, fmt in cases:
        data = Path(fmt).read_bytes()
        def call(mode, src, fail=False, short=True):
            args = ["./"+binary, fmt, mode] + (["short"] if short else [])
            p = sp.run(args, input=src, capture_output=True, timeout=60)
            assert p.returncode == int(fail), (args, len(src), p.returncode, p.stderr[:100])
            return p.stdout
        assert call("d", data) == payload
        assert call("d", data+data) == payload * 2
        call("d", data[:-1], fail=True)
        if fmt == "xz":
            assert call("d", Path("sha").read_bytes()) == payload
        if fmt == "lz4":
            assert call("d", Path("linked").read_bytes()) == payload * 6
        for label, plain in [("sample", payload), ("empty", b""), ("multi", payload * 80)]:
            compressed = call("e", plain, short=label != "multi")
            assert call("d", compressed, short=label != "multi") == plain
            Path("out", binary+"."+fmt+"."+label).write_bytes(compressed)
        print(binary, fmt, "passed")

def verify():
    assert reference("lz4", Path("out/legacy").read_bytes(), "-d") == legacy
    for binary, fmt in cases:
        for label, plain in [("sample", payload), ("empty", b""), ("multi", payload * 80)]:
            data = Path("out", binary+"."+fmt+"."+label).read_bytes()
            assert reference(fmt, data, "-d") == plain, (binary, fmt, label)
        print(binary, fmt, "external decoder passed")

if __name__ == "__main__":
    if not __debug__:
        sys.exit("assertions required")
    {"prepare": prepare, "run": run, "verify": verify}[sys.argv[1]]()
