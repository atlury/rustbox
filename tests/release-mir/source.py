"""Join statement starts to exact release MIR bodies, syntax and diagnostic DWARF."""
from collections import Counter, defaultdict
from itertools import chain
from hashlib import sha256
from pathlib import Path
import csv
import gzip
import os
import re
import subprocess as sp
import sys

import values

arches = ("aarch64", "x86_64")
location = re.compile(r"scope \d+ at (.+\.rs):(\d+):\d+: \d+:\d+(?: \(#\d+\))?$")


def rows(path):
    with path.open() as src:
        yield from csv.DictReader(src, delimiter="\t")


def annotated(plain, spans):
    # Match against the entire original line before looking for comments.
    # In particular, a URL or '//' inside a literal cannot shorten an instruction.
    original = iter(plain.splitlines())
    op = next(original, None)
    for line in spans.splitlines():
        if op is not None and line.startswith(op):
            tail = line[len(op):].lstrip()
            if not tail or tail.startswith("// "):
                if m := location.search(tail):
                    yield op.strip(), (os.path.normpath(m[1]), int(m[2]))
                op = next(original, None)
                continue
        if not line.lstrip().startswith("// "):
            raise ValueError(("different compiler outputs", op, line))
    if op is not None:
        raise ValueError(("missing statement", op))


def key(path, text):
    return path.name.split("-")[0], tuple(re.findall(r"^fn .+$", text, re.M))


def join(arch, root, spans, inventory, lengths, out):
    directory = Path(arch + "-unknown-linux-musl/release/deps")
    candidates = {}
    for path in (spans / directory).glob("*.mir"):
        k = key(path, path.read_text())
        if k in candidates:
            raise ValueError(("ambiguous source spans", path))
        candidates[k] = path
    table, flow = rows(inventory / (arch + ".tsv")), rows(inventory / (arch + "-flow.tsv"))
    links, origins = defaultdict(set), defaultdict(set)
    with (out / (arch + "-sources.tsv")).open("w") as f:
        w = csv.writer(f, delimiter="\t")
        w.writerow(("id", "mir", "line", "checked_here", "source", "start", "local_starts", "signature"))
        total = missing = 0
        for path in sorted((root / directory).glob("*.mir")):
            raw = path.read_text()
            expanded = candidates.pop(key(path, raw)).read_text()
            prev, line = 0, 1
            marked = values.bodies(expanded)
            for pos, sig, body in values.bodies(raw):
                line += raw.count("\n", prev, pos)
                prev = pos
                total += 1
                r, t = next(table), next(flow)
                digest = sha256((sig + "\n" + body + "}").encode()).hexdigest()
                if (path.name, str(line), sig, digest) != (r["mir"], r["line"], r["signature"], t["body_sha256"]) or any(
                        r[k] != t[k] for k in ("mir", "line", "checked_here")):
                    raise ValueError(("inventory mismatch", path, line))
                _, header, traced = next(marked)
                if header != sig:
                    raise ValueError(("wrong body", header, sig))
                origin, starts = None, set()
                for op, loc in annotated(body, traced):
                    if loc[0] not in lengths:
                        continue
                    if not 1 <= loc[1] <= lengths[loc[0]]:
                        raise ValueError(loc)
                    if op.startswith("let mut _0:"):
                        origin = loc
                    if op and not op.startswith(("let ", "debug ", "scope ", "//", "StorageLive(",
                                                 "StorageDead(", "bb", "}", "return;", "goto ")):
                        starts.add(loc)
                if origin is None:
                    raise ValueError(("missing return place", sig))
                origins[origin].add((total, int(r["checked_here"])))
                if not starts:
                    missing += 1
                for loc in starts:
                    links[loc].add((total, int(r["checked_here"])))
                w.writerow((total, path.name, line, r["checked_here"], *origin, len(starts), sig))
            if next(marked, None):
                raise ValueError(path)
        if candidates or next(table, None) or next(flow, None) or not total:
            raise ValueError("incomplete source join")
    print(arch, total, "exact MIR bodies,", missing, "without local operation starts")
    return links, origins


def generate(report, build, spans, inventory, out):
    out.mkdir(exist_ok=False)
    rev = (report / "revision").read_text().strip()
    trees = ["applets", "crates", "platform", "engines"]
    sp.run(["git", "diff", "--quiet", rev, "--", *trees, "Makefile", "Cargo.toml", "Cargo.lock", ".cargo", ":(exclude)**/.DS_Store"], check=True)
    with (report / "files.csv").open() as f:
        files = {r["path"]: r for r in csv.DictReader(f)
                 if r["path"].split("/")[0] in trees and r["path"].endswith(".rs")}
    lengths = {p: int(r["lines"]) for p, r in files.items()}
    owners = {}
    with gzip.open(report / "lines.csv.gz", "rt") as f:
        for r in csv.DictReader(f):
            if r["path"] in files:
                for i in range(int(r["first"]), int(r["last"]) + 1):
                    owners[r["path"], i] = r["arm_owners"], r["x86_owners"]
    links, origins = zip(*(join(a, build, spans, inventory, lengths, out) for a in arches))
    tool = out / "host"
    sp.run(["cargo", "build", "--frozen", "--manifest-path", str(values.here / "types/Cargo.toml"),
            "--features", "lines", "--bin", "source-lines", "--target-dir", tool], check=True)
    items = sp.check_output([tool / "debug/source-lines"], input="\n".join(files), text=True)
    stats = Counter()
    scopes = defaultdict(Counter)
    statuses = ["arm_checked", "arm_open", "x86_checked", "x86_open"]

    def ids(groups):
        return [" ".join(str(i) for i, checked in sorted(group) if checked == flag)
                for group in groups for flag in (1, 0)]

    with gzip.open(out / "rust.tsv.gz", "wt") as f:
        w = csv.writer(f, delimiter="\t")
        w.writerow(["path", "line", "role", "item", "first", "last", "arm_dwarf", "x86_dwarf", *statuses])
        for row in items.splitlines():
            p, n, role, name, first, last = row.split("\t")
            loc = p, int(n)
            dwarf = owners.pop(loc)
            linked = ids(mapping.get(loc, ()) for mapping in links)
            w.writerow([p, n, role, name, first, last, *dwarf, *linked])
            debug, checked, pending = any(dwarf), bool(linked[0] or linked[2]), bool(linked[1] or linked[3])
            stats[role, debug, checked, pending] += 1
            if role in ("function", "method", "trait method"):
                scopes[p, int(first), int(last), name].update(
                    code=1, dwarf=int(debug), linked=int(checked or pending))
    with (out / "functions.tsv").open("w") as f:
        w = csv.writer(f, delimiter="\t")
        w.writerow(["path", "first", "last", "item", "code_lines", "dwarf_lines", "start_lines", *statuses])
        for (p, first, last, name), counts in sorted(scopes.items()):
            # Include nested functions and closures. A parent can have both open and checked bodies.
            groups = [set(chain.from_iterable(mapping.get((p, i), ()) for i in range(first, last+1)))
                      for mapping in origins]
            w.writerow([p, first, last, name, counts["code"], counts["dwarf"], counts["linked"], *ids(groups)])
    if owners or sum(stats.values()) != sum(lengths.values()) or not files:
        raise ValueError("incomplete source inventory")
    with (out / "roles.csv").open("w") as f:
        w = csv.writer(f)
        w.writerow(["role", "debug_location", "checked_start", "open_start", "lines"])
        w.writerows([*k, n] for k, n in sorted(stats.items()))
    (out / "revision").write_text(rev + "\n")
    print(len(lengths), "files,", sum(lengths.values()), "lines,", len(set(links[0]) | set(links[1])),
          "distinct local operation start lines")


if __name__ == "__main__":
    if len(sys.argv) != 6:
        sys.exit("source.py LINE_REPORT RELEASE_BUILD SPAN_BUILD PROOFS OUTPUT")
    generate(*map(Path, sys.argv[1:]))
