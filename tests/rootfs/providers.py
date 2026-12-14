"""Optional rootfs overlays from SHA-256 pinned Alpine APKs. No package scripts."""
from fnmatch import fnmatchcase
import gzip
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
import tempfile

MACHINES = {"aarch64": 183, "x86_64": 62}
MUSL = {"musl": {"lib/ld-musl-{arch}.so.1": "lib/ld-musl-{arch}.so.1"}}
MUSL_LINK = {"lib/libc.musl-{arch}.so.1": "ld-musl-{arch}.so.1"}


def pins(arch, lock):
    if arch not in MACHINES:
        raise ValueError(f"unsupported target {arch}")
    packages = {}
    for line in Path(lock).read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        row = re.fullmatch(r"([0-9a-f]{64})\s+((aarch64|x86_64)/([\w.+-]+)-[0-9][\w.+~]*-r[0-9]+\.apk)", line)
        if not row:
            raise ValueError(f"invalid package pin {line!r}")
        digest, path, target, name = row.groups()
        if target == arch:
            if name in packages:
                raise ValueError(f"duplicate package pin {name}")
            packages[name] = path, digest
    if not packages:
        raise ValueError(f"no {arch} pins")
    return packages


def checked(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"SHA-256 mismatch: {path}")
    return data


def fetch(arch, cache, lock, repo="main", community=()):
    """Download missing pinned inputs only. Set community to a set of package names."""
    for name, (rel, digest) in pins(arch, lock).items():
        target = Path(cache) / rel
        if target.exists():
            checked(target, digest)
            continue
        section = "community" if name in community else repo
        if section not in ("main", "community"):
            raise ValueError(f"unknown Alpine repository {section}")
        target.parent.mkdir(parents=True, exist_ok=True)
        url = f"https://dl-cdn.alpinelinux.org/alpine/v3.22/{section}/{rel}"
        with tempfile.NamedTemporaryFile(dir=target.parent) as out:
            subprocess.run(["curl", "-fsSL", "--proto", "=https", "--retry", "2",
                            "--max-time", "120", url], stdout=out, check=True)
            checked(Path(out.name), digest)
            os.link(out.name, target)


def validate(entries):
    for path, value in entries.items():
        parts = path.split("/")
        if any(c in ("", ".", "..") for c in parts) or "\0" in path:
            raise ValueError(f"invalid destination {path!r}")
        if any(str(p) in entries for p in PurePosixPath(path).parents):
            raise ValueError(f"file as parent of {path}")
        if isinstance(value, str):
            depth = len(parts) - 1
            if not value or value.startswith("/") or "\0" in value:
                raise ValueError(f"invalid link {path}")
            for p in PurePosixPath(value).parts:
                depth += -1 if p == ".." else 1
                if depth < 0:
                    raise ValueError(f"escaping link {path}")


def build(arch, cache, lock, files, links=None):
    """files[package][exact path or glob] = destination. A trailing / retains each basename."""
    packages = pins(arch, lock)
    entries = {}

    def add(path, data):
        if path in entries:
            raise ValueError(f"duplicate output {path}")
        entries[path] = data

    for package, selections in files.items():
        rel, digest = packages[package]
        data = checked(Path(cache) / rel, digest)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz", ignore_zeros=True) as apk:
            regular = [e for e in apk if e.isfile() and not e.name.startswith(".")]
            for src, dst in selections.items():
                src, dst = src.format(arch=arch), dst.format(arch=arch)
                matches = [e for e in regular if fnmatchcase(e.name, src)]
                if not matches or (not dst.endswith("/") and len(matches) != 1):
                    raise ValueError(f"{rel}: {len(matches)} regular files match {src!r}")
                for member in matches:
                    content = apk.extractfile(member).read()
                    if content.startswith(b"\x7fELF") and (
                        len(content) < 64 or content[4:6] != b"\x02\x01"
                        or int.from_bytes(content[18:20], "little") != MACHINES[arch]
                    ):
                        raise ValueError(f"wrong ELF architecture in {rel}: {member.name}")
                    add(dst + PurePosixPath(member.name).name if dst.endswith("/") else dst, content)
    for path, target in (links or {}).items():
        add(path.format(arch=arch), target.format(arch=arch))
    validate(entries)
    return entries


def mode(value):
    if isinstance(value, str):
        return 0o777
    return 0o755 if value.startswith((b"\x7fELF", b"#!")) else 0o644


def pack(entries, output):
    """Sorted, zero-time, uid/gid zero archive. No staging directory metadata."""
    validate(entries)
    with Path(output).open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as archive:
            for path, data in sorted(entries.items()):
                item = tarfile.TarInfo(path)
                item.mode = mode(data)
                if isinstance(data, str):
                    item.type = tarfile.SYMTYPE
                    item.linkname = data
                    archive.addfile(item)
                else:
                    item.size = len(data)
                    archive.addfile(item, io.BytesIO(data))


def install(entries, root):
    """Stage into a private build tree. Reject conflicts before creating any files."""
    validate(entries)
    root = Path(root)
    if root.is_symlink() or root.resolve() == Path("/"):
        raise ValueError("expected a private staging root")
    pending = []
    for path, val in entries.items():
        dest = root / path
        for parent in reversed(PurePosixPath(path).parents):
            d = root / parent
            if d.is_symlink() or (d.exists() and not d.is_dir()):
                raise ValueError(f"invalid stage directory {d}")
        if dest.is_symlink():
            if os.readlink(dest) == val:
                continue
        elif not dest.exists():
            pending.append((dest, val))
            continue
        elif dest.is_file() and stat.S_IMODE(dest.stat().st_mode) == mode(val) and dest.read_bytes() == val:
            continue
        raise ValueError(f"stage conflict at {dest}")
    for dest, val in pending:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(val, str):
            dest.symlink_to(val)
        else:
            with dest.open("xb") as f:
                f.write(val)
            dest.chmod(mode(val))
