#!/usr/bin/env python3
"""Share checksum-verified Rust archives across local Linux multicall relinks."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import NamedTemporaryFile

from verify_unused_type_rebase import ROOT, digest, read

VOLUME = "rustbox-grouped-link-archives-v1"
IMAGE = "rustbox-e2fsprogs:2026-11-24"
DOCKER = ["docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64"]
SHA = re.compile(r"[0-9a-f]{64}")
CACHE = Path("/cache")


def archive_paths(release, selection):
    """Map original host paths to their exact control or selected cold bytes."""
    paths = {}
    def add(relative, checksum):
        path = Path(relative)
        if (path.parts[:2] != ("work", "analysis") or ".." in path.parts or path.suffix != ".a"
                or not SHA.fullmatch(checksum) or "," in str(path)):
            raise ValueError(f"invalid compiler archive path {path}")
        if path in paths and paths[path] != checksum:
            raise ValueError(f"conflicting archive checksums for {path}")
        paths[path] = checksum
    for key, entry in selection["archives"].items():
        receipt = entry["pilot"]
        if key != receipt["archive"] or receipt["control_sha256"] != release["source_library_sha256"][key]:
            raise ValueError(f"unrecognized control archive {key}")
        add(key, receipt["control_sha256"])
        add(Path(entry["directory"]) / Path(key).name, receipt["candidate_sha256"])
    # Engine namespacing also reads the unselected engines in these two families.
    families = {k.parts[2] for k in paths if k.parts[2] in ("iproute2-7.3.0", "e2fsprogs-1.47.4")}
    for key, checksum in release["source_library_sha256"].items():
        path = Path(key)
        if path.parts[2] in families and path.name.endswith("_audit.a"):
            add(path, checksum)
    return paths


def verified_objects(root, names):
    matches = set()
    for name in set(names):
        if not SHA.fullmatch(name):
            raise ValueError("invalid archive cache checksum")
        path = root / name
        if path.is_file() and digest(path) == name:
            matches.add(name)
    return matches


def available(names):
    wanted = sorted(set(names))
    output = subprocess.check_output([*DOCKER, "-v", VOLUME + ":/cache:ro", "-v", f"{ROOT}:/work:ro",
                                      "-w", "/work", IMAGE, "python3", "-B",
                                      "scripts/grouped_link_archive_cache.py", "verify", *wanted])
    found = set(json.loads(output))
    if not found.issubset(wanted):
        raise ValueError("Linux returned an unexpected archive cache checksum")
    return found


def mounts(control, selected, *, cached=None):
    """Linux still validates the mounted inputs during namespace preparation and linking."""
    if selected["parent_link_sha256"] != digest(control):
        raise ValueError("archive cache selection belongs to another compiler control")
    paths = archive_paths(read(control), selected)
    cached = available(paths.values()) if cached is None else cached
    flags = []
    for path, expected in sorted(paths.items()):
        if expected in cached:
            if digest(ROOT / path) != expected:
                raise ValueError(f"host archive differs from the selected bytes: {path}")
            flags.extend(["--mount", f"type=volume,src={VOLUME},dst=/work/{path},volume-subpath={expected},volume-nocopy,readonly"])
    return flags


def install(stream, root):
    """Publish each completed file atomically. A broken transfer leaves no usable partial object."""
    with tarfile.open(fileobj=stream, mode="r|", bufsize=1024**2) as archive:
        for member in archive:
            if not member.isreg() or not SHA.fullmatch(member.name) or member.size <= 0:
                raise ValueError("expected a regular archive named by its SHA-256 digest")
            with NamedTemporaryFile(dir=root, prefix=".import-", delete=False) as temp:
                incoming = Path(temp.name)
                try:
                    with archive.extractfile(member) as source:
                        h = sha256()
                        while block := source.read(1024**2):
                            h.update(block)
                            temp.write(block)
                    temp.flush()
                    if h.hexdigest() != member.name or incoming.stat().st_size != member.size:
                        raise ValueError("Linux archive copy differs from its declared content")
                    os.chmod(incoming, 0o444)
                    os.fsync(temp.fileno())
                    os.replace(incoming, root / member.name)
                finally:
                    incoming.unlink(missing_ok=True)


def seed(control, selections, *, common_only=False, cold_directories=(), originals=()):
    release = read(control)
    wanted = {}
    common = None
    for selection in selections:
        manifest = read(selection)
        if manifest["parent_link_sha256"] != digest(control):
            raise ValueError("archive cache cannot combine different compiler controls")
        paths = archive_paths(release, manifest)
        checksums = set(paths.values())
        common = checksums if common is None else common & checksums
        for path, expected in paths.items():
            wanted.setdefault(expected, ROOT / path)
    if common_only:
        wanted = {k: wanted[k] for k in common}
    for folder in cold_directories:
        row = read(folder / "pilot.json")
        if common_only or row["control_binary_sha256"] != release["binary"]["sha256"]:
            raise ValueError("individual cold inputs require the same compiler control")
        relative = folder.resolve().relative_to(ROOT)
        archive = row["archive"]
        subset = dict(archives={archive: dict(directory=str(relative), pilot=row)})
        for path, checksum in archive_paths(release, subset).items():
            wanted.setdefault(checksum, ROOT / path)
    for key in originals:
        path = Path(key)
        expected = release["source_library_sha256"].get(key)
        if (common_only or path.parts[:2] != ("work", "analysis") or ".." in path.parts
                or path.suffix != ".a" or not expected or not SHA.fullmatch(expected)
                or digest(ROOT / path) != expected):
            raise ValueError(f"unexpected pinned host archive {key}")
        wanted.setdefault(expected, ROOT / path)
    if not wanted:
        raise ValueError("no compiler archive inputs to stage")
    missing = wanted.keys() - available(wanted)
    if missing:
        cmd = [*DOCKER, "-i", "-v", VOLUME + ":/cache", "-v", f"{ROOT}:/work:ro", "-w", "/work",
               IMAGE, "python3", "-B", "scripts/grouped_link_archive_cache.py", "install"]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE) as process:
            try:
                with process.stdin, tarfile.open(fileobj=process.stdin, mode="w|", bufsize=1024**2) as archive:
                    for expected in sorted(missing):
                        path = wanted[expected]
                        metadata = tarfile.TarInfo(expected)
                        metadata.size = path.stat().st_size
                        with path.open("rb") as source:
                            archive.addfile(metadata, source)
            finally:
                process.stdin.close()
            if process.wait():
                raise ValueError("Linux rejected the streamed archive inputs")
    if missing and available(missing) != missing:
        raise ValueError("Linux archive store is incomplete after the checked transfer")
    return dict(available=len(wanted), copied=len(missing), bytes_copied=sum(wanted[k].stat().st_size for k in missing))


def compare_inputs(control, folder):
    """Read the same cold archive and its original from both Linux mounts."""
    row = read(folder / "pilot.json")
    key = row["archive"]
    selected = dict(parent_link_sha256=digest(control), archives={
        key:dict(pilot=row, directory=str(folder.resolve().relative_to(ROOT)))})
    labels = {"/work/" + key:row["control_sha256"],
              "/work/" + selected["archives"][key]["directory"] + "/" + Path(key).name:row["candidate_sha256"]}
    cache_flags = mounts(control, selected)
    if not all(any(f"dst={path}," in flag for flag in cache_flags) for path in labels):
        raise ValueError("stage the control and candidate before comparing their reads")
    measure = ("import hashlib,json,sys,time\nfrom pathlib import Path\n"
               "for name in sys.argv[1:]:\n"
               " p=Path(name); t=time.monotonic(); h=hashlib.sha256(p.read_bytes()).hexdigest()\n"
               " print(json.dumps([name,h,p.stat().st_size,time.monotonic()-t]))")
    results = {}
    for source, flags in (("host_bind", []), ("linux_volume", cache_flags)):
        raw = subprocess.check_output([*DOCKER, "-v", f"{ROOT}:/work:ro", *flags, IMAGE,
                                       "python3", "-c", measure, *labels])
        readings = [json.loads(line) for line in raw.splitlines()]
        if {p:h for p,h,_,_ in readings} != labels:
            raise ValueError("Linux saw different control or candidate archive bytes")
        results[source] = {p:dict(sha256=h, bytes=size, seconds=seconds) for p,h,size,seconds in readings}
    return dict(compiler_control_sha256=digest(control), pilot_sha256=digest(folder / "pilot.json"),
                cache_driver_sha256=digest(Path(__file__)), image=IMAGE, reads=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_subparsers(dest="mode", required=True)
    modes.add_parser("install")
    modes.add_parser("verify").add_argument("checksums", nargs="*")
    prefill = modes.add_parser("seed")
    prefill.add_argument("control", type=Path)
    prefill.add_argument("selections", nargs="*", type=Path)
    prefill.add_argument("--original", action="append", default=[], help="verify or restore one pinned control archive by its release path")
    prefill.add_argument("--cold", type=Path, action="append", default=[], help="stage inputs from a cold archive receipt")
    prefill.add_argument("--common", action="store_true", help="copy only archives shared by every supplied selection")
    comparison = modes.add_parser("compare")
    comparison.add_argument("control", type=Path)
    comparison.add_argument("folder", type=Path)
    comparison.add_argument("output", type=Path)
    a = cli.parse_args()
    if a.mode == "install":
        install(sys.stdin.buffer, CACHE)
    elif a.mode == "verify":
        print(json.dumps(sorted(verified_objects(CACHE, a.checksums))))
    elif a.mode == "compare":
        from verify_unused_type_rebase import write_result
        write_result(a.output, compare_inputs(a.control, a.folder))
    else:
        print(json.dumps(seed(a.control, a.selections, common_only=a.common, cold_directories=a.cold, originals=a.original), sort_keys=True))
