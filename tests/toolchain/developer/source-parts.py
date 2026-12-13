"""Pack a trusted, clean Linux source tree for a case-sensitive guest filesystem."""
import hashlib
import io
from pathlib import Path
import sys
import tarfile

archive, directory = sys.argv[1:]
out = Path(directory)
out.mkdir()
parts = entries = 0
files = []
with tarfile.open(archive, "r|gz") as source:
    target = None
    for item in source:
        name = item.name
        if not (name == "kernel" or name.startswith("kernel/")) or ".." in name.split("/"):
            sys.exit(f"unexpected source path {name!r}")
        if target is None or target.offset >= 64 << 20 or entries % 5000 == 0:
            if target is not None:
                target.close()
            parts += 1
            target = tarfile.open(out / f"{parts:04}.tar.gz", "w:gz",
                                  format=tarfile.GNU_FORMAT, compresslevel=1)
        if item.isfile():
            data = source.extractfile(item).read()
            target.addfile(item, io.BytesIO(data))
            files.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
        elif item.isdir() or item.issym():
            target.addfile(item)
        else:
            sys.exit(f"unexpected source type for {name}")
        entries += 1
    if not files:
        sys.exit("missing Linux source files")
    target.close()
for i in range(0, len(files), 1200):
    (out / f"check.{i:06}").write_text("".join(files[i:i+1200]))
print(f"source: {parts} archives, {entries} entries, {len(files)} regular files")
