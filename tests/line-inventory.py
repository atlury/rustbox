"""Map tracked lines to diagnostic DWARF rows and release inputs. Run at the repo root."""
import csv
import gzip
import os
import re
import shlex
import subprocess as sp
import sys
from collections import defaultdict
from pathlib import Path

if len(sys.argv) != 5:
    sys.exit("usage: line-inventory.py BUILD DEBUG INSTALL OUTPUT")
build, debug, install, out = map(Path, sys.argv[1:])
root = Path.cwd()
sp.run(["git", "diff", "--quiet", "HEAD", "--", "*.rs", "*Cargo.toml", "Cargo.lock",
        ".cargo", "Makefile"], check=True)
out.mkdir(parents=True, exist_ok=True)
rev = sp.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
(out / "revision").write_text(rev + "\n")
tree = sp.check_output(["git", "ls-tree", "-rz", rev]).decode().split("\0")
objects = {}
for item in tree[:-1]:
    meta, path = item.split("\t", 1)
    mode, kind, sha = meta.split()
    if kind != "blob":
        sys.exit("unhandled git object " + path)
    objects[path] = (mode, sha)


def local(path):
    return os.path.relpath(path, root) if os.path.isabs(path) else os.path.normpath(path)


def locations(binary):
    with sp.Popen(["llvm-dwarfdump", "--debug-line", binary], stdout=sp.PIPE, text=True) as p:
        for row in p.stdout:
            if row.startswith("0x"):
                if "end_sequence" not in row:
                    _, line, _, idx, *_ = row.split()
                    path = files.get(int(idx))
                    if path in objects and line != "0":
                        yield path, int(line)
            elif row.startswith("debug_line["):
                dirs, files = {0: "."}, {}
            elif row.startswith("include_directories["):
                dirs[int(row.split("[")[1].split("]")[0])] = row.split('"')[1]
            elif row.startswith("file_names["):
                idx = int(row.split("[")[1].split("]")[0])
            elif row.strip().startswith("name:"):
                name = row.split('"')[1]
            elif row.strip().startswith("dir_index:"):
                files[idx] = local(os.path.join(dirs[int(row.split()[1])], name))
    if p.returncode:
        sys.exit("dwarfdump failed on " + str(binary))


inputs, rows = defaultdict(set), defaultdict(set)
aliases = {}
with (out / "commands.csv").open("w") as f:
    commands = csv.writer(f)
    commands.writerow(["target", "command", "owner", "bytes_charged_once"])
    for arch in ("aarch64", "x86_64"):
        rel = Path(arch + "-unknown-linux-musl") / "release"
        directory = install / arch / "full/usr/bin"
        owners = {}
        for exe in sorted(directory.iterdir()):
            owner = exe.resolve(strict=True).name
            owners[exe.name] = owner
            commands.writerow([arch, exe.name, owner, 0 if exe.is_symlink() else exe.stat().st_size])
            if exe.is_symlink():
                continue
            if exe.read_bytes() != (build / rel / owner).read_bytes():
                sys.exit("installed binary differs from build " + str(exe))
            deps = (build / rel / (owner + ".d")).read_text().splitlines()[0]
            for path in shlex.split(deps.split(": ", 1)[1]):
                inputs[local(path), arch].add(owner)
            seen = set(locations(debug / rel / owner))
            if not seen:
                sys.exit("no local debug rows for " + owner)
            for key in seen:
                rows[key, arch].add(owner)
        if (aliases and aliases != owners) or not set(owners.values()) <= owners.keys():
            sys.exit("install trees disagree or reference external owners")
        aliases = owners


def names(table, key):
    return tuple(" ".join(sorted(table.get((key, a), ()))) for a in ("aarch64", "x86_64"))


def role(path):
    top = path.split("/")[0]
    if top in ("backup", "tests", "proofs"):
        return top
    if path.endswith(".DS_Store"):
        return "desktop metadata"
    if "/tests/" in path or "/examples/" in path:
        return "test or example"
    if path.endswith(".rs"):
        if top == "platform":
            return "platform"
        return top if any(names(inputs, path)) else "review inactive source"
    if Path(path).name in ("Makefile", "Cargo.toml", "Cargo.lock", "config.toml"):
        return "build configuration"
    return "other tracked material"


with sp.Popen(["git", "cat-file", "--batch"], stdin=sp.PIPE, stdout=sp.PIPE) as git, \
        (out / "files.csv").open("w") as f, gzip.open(out / "lines.csv.gz", "wt") as g:
    files, lines = csv.writer(f), csv.writer(g)
    files.writerow(["path", "kind", "role", "bytes", "lines", "arm_inputs", "x86_inputs", "arm_rows", "x86_rows", "both", "neither"])
    lines.writerow(["path", "first", "last", "arm_owners", "x86_owners"])
    for path, (mode, sha) in objects.items():
        git.stdin.write((sha + "\n").encode())
        git.stdin.flush()
        size = int(git.stdout.readline().split()[2])
        data = git.stdout.read(size)
        if git.stdout.read(1) != b"\n":
            sys.exit("incomplete blob " + path)
        kind = "symlink" if mode == "120000" else "binary" if b"\0" in data else "text"
        total = data.count(b"\n") + int(bool(data) and not data.endswith(b"\n")) if kind == "text" else 0
        first, prev = 1, ("", "")
        counts = [0] * 4
        for line in range(1, total + 1):
            cur = names(rows, (path, line))
            counts[bool(cur[0]) + 2 * bool(cur[1])] += 1
            if cur != prev:
                if line > first:
                    lines.writerow([path, first, line - 1, *prev])
                first, prev = line, cur
        if total:
            lines.writerow([path, first, total, *prev])
        n, a, x, b = counts
        files.writerow([path, kind, role(path), size, total, *names(inputs, path), a+b, x+b, b, n])
    git.stdin.close()
if git.returncode:
    sys.exit("git cat-file failed")
