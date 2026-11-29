#!/usr/bin/env python3
"""Export and prepare the pinned x86-64 glibc and GNU linker for a Rustbox static relink."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from collections import Counter
from pathlib import Path
from hashlib import sha256
import shlex
import shutil
import subprocess
import tarfile

from prepare_static_link_bindings import GETOPT
from verify_unused_type_rebase import ROOT, digest, read, write_result

MANIFEST = ROOT / "evidence/static-glibc-sysroot-inputs.json"
WEAK = "obstack_alloc_failed_handler"
CRT = ("crt1.o", "Scrt1.o", "crti.o", "crtn.o", "rcrt1.o", "gcrt1.o")


def inputs(pins):
    for name, sha in pins["glibc"].items():
        yield Path("usr/lib") / name, Path("sysroot/usr/lib") / name, sha
    for path, sha in pins["binutils"].items():
        source = Path("usr/bin" if path.startswith("bin/") else "usr/lib") / Path(path).name
        yield source, Path("binutils") / path, sha


def export(root, output, pins):
    for source, rel, expected in inputs(pins):
        dest = output / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if digest(root / source) != expected:
            raise ValueError(f"unexpected package input {source}")
        shutil.copy2(root / source, dest)


def export_image(output, pins):
    files = {}
    for source, rel, expected in inputs(pins):
        files.setdefault(str(source), []).append((output / rel, expected))
    command = ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--platform", "linux/amd64",
               pins["image"], "tar", "-chf", "-", "-C", "/", "--", *sorted(files)]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as entries:
            for member in entries:
                if not member.isfile() or member.name not in files:
                    raise ValueError(f"unexpected package member {member.name}")
                data = entries.extractfile(member).read()
                for dest, expected in files.pop(member.name):
                    if sha256(data).hexdigest() != expected:
                        raise ValueError(f"package hash differs for {member.name}")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)
                    dest.chmod(member.mode & 0o755)
        if proc.wait() or files:
            raise ValueError(f"incomplete package export: {sorted(files)}")


def global_bindings(nm, archive):
    output = subprocess.check_output([nm, "-A", "-g", "-P", archive], text=True, stderr=subprocess.DEVNULL)
    # GNU nm prepends the archive path and member. Keep each member's symbol multiplicity.
    rows = Counter()
    prefix = str(archive) + "["
    for line in output.splitlines():
        location, symbol = line.removeprefix(prefix).split("]: ", 1)
        name, kind, *_ = symbol.split()
        rows[location, name, kind] += 1
    return rows


def prepare(bundle, stage, pins):
    bundle, stage = bundle.resolve(), stage.resolve()
    for _, rel, expected in inputs(pins):
        if digest(bundle / rel) != expected:
            raise ValueError(f"unexpected linker input {rel}")
    tools, private = stage / "tools", stage / "providers"
    tools.mkdir(parents=True)
    private.mkdir()
    runtime = bundle / "binutils/runtime"
    lib = bundle / "sysroot/usr/lib"
    for name in ("ld.bfd", "ar", "nm", "ranlib", "objcopy", "readelf"):
        wrapper = tools / ("ld" if name == "ld.bfd" else name)
        cmd = [runtime / "ld-linux-x86-64.so.2", "--library-path", runtime, bundle / "binutils/bin" / name]
        wrapper.write_text('#!/bin/sh\nexec ' + shlex.join(list(map(str, cmd))) + ' "$@"\n')
        wrapper.chmod(0o755)
    for name in CRT:
        (tools / name).symlink_to(lib / name)
    nm = tools / "nm"
    public = subprocess.check_output([nm, "-D", "-P", "--defined-only", lib / "libc.so.6"], text=True)
    exports = {line.split()[0].split("@")[0] for line in public.splitlines() if line.strip()}
    if exports.intersection(GETOPT) or WEAK not in exports:
        raise ValueError("glibc shared symbol visibility differs")
    original = global_bindings(nm, lib / "libc.a")
    renames = {name: "__rustbox_glibc" + name for name in GETOPT}
    names = {name for _, name, _ in original}
    if not names.issuperset(renames) or names.intersection(renames.values()):
        raise ValueError("glibc private option parser symbols differ")
    mapping = stage / "libc.rename"
    mapping.write_text("".join(f"{old} {new}\n" for old, new in renames.items()))
    result = private / "libc.a"
    subprocess.run([tools / "objcopy", "--redefine-syms=" + str(mapping), "--weaken-symbol=" + WEAK,
                    lib / "libc.a", result], check=True)
    expected = Counter()
    for (member, name, kind), count in original.items():
        binding = "V" if name == WEAK and kind in ("B", "D") else kind
        expected[member, renames.get(name, name), binding] += count
    if global_bindings(nm, result) != expected or digest(result) != pins["prepared_libc_sha256"]:
        raise ValueError("prepared glibc archive or member bindings differ")
    math = (lib / "libm.a").read_text()
    group = "GROUP ( /usr/lib/libm-2.44.a /usr/lib/libmvec.a )"
    if math.count(group) != 1:
        raise ValueError("unexpected glibc libm linker script")
    (private / "libm.a").write_text(math.replace(group, group.replace("/usr/lib/", "")))
    return ["-B" + str(tools) + "/", "-L" + str(private), "-L" + str(lib)]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    unpack = commands.add_parser("export", help="copy pinned package files from an Arch filesystem")
    unpack.add_argument("root", type=Path)
    unpack.add_argument("bundle", type=Path)
    container = commands.add_parser("export-image", help="export the pinned files from the local Docker image")
    container.add_argument("bundle", type=Path)
    build = commands.add_parser("prepare", help="generate compiler arguments in a fresh build directory")
    build.add_argument("bundle", type=Path)
    build.add_argument("stage", type=Path)
    args = parser.parse_args()
    pins = read(MANIFEST)
    if args.action == "export":
        export(args.root, args.bundle, pins)
    elif args.action == "export-image":
        export_image(args.bundle, pins)
    else:
        flags = prepare(args.bundle, args.stage, pins)
        write_result(args.stage / "link-flags.json", dict(flags=flags, inputs_sha256=digest(MANIFEST)))
