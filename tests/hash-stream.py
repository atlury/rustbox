"""Compare Linux Rustbox digests with independent hashlib implementations."""
import hashlib
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

bin_dir = Path(sys.argv[1]).resolve()
cases = [
    (["sha1sum"], hashlib.sha1),
    (["cksum", "-a", "sm3"], lambda: hashlib.new("sm3")),
    (["b2sum"], hashlib.blake2b),
    (["b2sum", "-l", "160"], lambda: hashlib.blake2b(digest_size=20)),
]
for bits in (224, 256, 384, 512):
    cases.append((["cksum", "-a", "sha3", "-l", str(bits)], getattr(hashlib, f"sha3_{bits}")))

# Catch attempts to buffer the whole file even if the old cap is raised.
resource.setrlimit(resource.RLIMIT_AS, (64 << 20, 64 << 20))
sizes = {0, 1}
for edge in (56, 64, 72, 104, 128, 136, 144, 8192, 16384):
    sizes.update((edge - 1, edge, edge + 1))
data = bytes(range(256)) * 65
count = 0
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    for size in sorted(sizes):
        Path(str(size)).write_bytes(data[:size])
    with open("image", "wb") as f:
        f.truncate((128 << 20) + 1)
    for args, digest in cases:
        files = [str(s) for s in sorted(sizes)]
        if args[0] == "sha1sum" or args[-1] in ("sm3", "256", "b2sum"):
            files.append("image")
        got = subprocess.check_output([bin_dir / args[0], *args[1:], *files]).splitlines()
        for name, line in zip(files, got, strict=True):
            ctx = digest()
            with open(name, "rb") as f:
                while chunk := f.read(65536):
                    ctx.update(chunk)
            want = ctx.hexdigest().encode()
            if args[0] == "cksum":
                actual = line.rsplit(b" = ", 1)[-1]
            else:
                actual = line.split()[0]
            if actual != want:
                sys.exit(f"{args} {name}: {line!r} expected {want!r}")
            count += 1
print(f"{count} digests matched with a 64 MiB address space")
