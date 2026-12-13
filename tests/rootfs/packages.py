"""Two script-free offline APK fixtures for the disposable rust-init guest."""
import gzip
import hashlib
import io
from pathlib import Path
import sys
import tarfile

def archive(name, data):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.GNU_FORMAT) as t:
        entry = tarfile.TarInfo(name)
        entry.size = len(data)
        entry.mode = 0o644
        t.addfile(entry, io.BytesIO(data))
    return gzip.compress(stream.getvalue(), mtime=0)

dest = Path(sys.argv[1])
dest.mkdir(parents=True, exist_ok=True)
for v in (1, 2):
    data = archive("usr/share/rustbox/version", f"{v}\n".encode())
    control = (f"pkgname = rb-test\npkgver = {v}.0-r0\narch = noarch\nsize = 2\n"
               f"pkgdesc = Rustbox guest probe\ndatahash = {hashlib.sha256(data).hexdigest()}\n")
    (dest/f"rb-test-{v}.0-r0.apk").write_bytes(archive(".PKGINFO", control.encode()) + data)
