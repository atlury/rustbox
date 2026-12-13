"""Linux only. Use the unpacked tar byte stream as a repeatable workload."""
from pathlib import Path
import filecmp, subprocess as sp, sys, time
from check import cases

def measure(args, src, dest, stream=False):
    with open(src, "rb") as inp, open(dest, "wb") as out:
        start = time.monotonic()
        with sp.Popen(args, stdin=sp.PIPE, stdout=out) as proc:
            while block := inp.read(65536):
                proc.stdin.write(block)
            proc.stdin.flush()
            # Sample while stdin is still open, before finalization. This
            # excludes the memory of Python that wait4 can charge to the child.
            status = Path(f"/proc/{proc.pid}/status").read_text()
            kib = next(int(l.split()[1]) for l in status.splitlines() if l.startswith("VmHWM:"))
            produced = out.tell()
            proc.stdin.close()
            assert proc.wait(timeout=90) == 0, args
        elapsed = time.monotonic() - start
        if stream:
            assert produced > 16, (args, "no payload before EOF", produced)
    return round(elapsed, 3), kib, produced

if __name__ == "__main__":
    if not __debug__:
        sys.exit("assertions required")
    with open("gmp.tar", "wb") as f:
        sp.run(["xz", "-dc", "gmp.tar.xz"], stdout=f, check=True)
    measure(["./shared", "xz", "d"], "gmp.tar.xz", "decoded")
    assert filecmp.cmp("gmp.tar", "decoded", shallow=False)
    with open("gmp.tar", "rb") as f:
        names = sp.check_output(["./archive"], stdin=f)
    ref = sp.check_output(["tar", "-tf", "gmp.tar"])
    assert names == ref.replace(b"\n", b"\0")
    print("GMP archive", len(names.split(b"\0")) - 1, "names matched")
    print("MiB build format encoded-bytes encode-s encode-KiB pre-EOF-bytes decode-s decode-KiB pre-EOF-bytes")
    for mib in (1, 8):
        with open("gmp.tar", "rb") as f, open("plain", "wb") as out:
            for _ in range(mib * 16):
                block = f.read(65536)
                assert len(block) == 65536
                out.write(block)
        for binary, fmt in cases:
            if len(sys.argv) > 1 and binary not in sys.argv[1:]:
                continue
            args = ["./" + binary, fmt]
            enc = measure(args+["e"], "plain", "packed", mib == 8)
            dec = measure(args+["d"], "packed", "decoded", mib == 8)
            assert filecmp.cmp("plain", "decoded", shallow=False)
            print(mib, binary, fmt, Path("packed").stat().st_size, *enc, *dec, flush=True)
