"""Certify local control flow separately from functional refinement."""
import csv
from hashlib import sha256
import re
import subprocess as sp

import values


def edges(block):
    if not block or any(re.search(r" -> (?:\[|bb|unwind)|^(?:return;|unreachable;|switchInt\()", op)
                        for op in block[:-1]):
        raise ValueError("missing or misplaced terminator")
    term = block[-1]
    if term in ("return;", "unreachable;"):
        return []
    if m := re.fullmatch(r"goto -> bb(\d+);", term):
        return [int(m[1])]
    if m := re.fullmatch(r"switchInt\(.+\) -> \[((?:\d+: bb\d+, )+otherwise: bb\d+)\];", term):
        arms = re.findall(r"(\d+|otherwise): bb(\d+)", m[1])
        if len(dict(arms)) == len(arms):
            return [int(j) for _, j in arms]
    if m := re.fullmatch(r"(?:assert\(.+\) -> \[success|.+\) -> \[return): bb(\d+), unwind unreachable\];", term):
        return [int(m[1])]
    if re.fullmatch(r".+\) -> unwind unreachable;", term):
        return []
    raise ValueError("unrecognized transfer: " + term)


def certificate(graph):
    """Rank by longest path after splitting at DFS loop headers."""
    if not graph:
        raise ValueError("empty graph")
    rank, headers = {}, set()
    # Iterative DFS also handles large generated match tables.
    for root in range(len(graph)):
        if root in rank:
            continue
        stack = [(root, iter(graph[root]))]
        rank[root] = None
        while stack:
            i, targets = stack[-1]
            j = next(targets, None)
            if j is None:
                stack.pop()
                rank[i] = max((1 + rank[k] for k in graph[i] if k not in headers), default=0)
            elif not 0 <= j < len(graph):
                raise ValueError("target outside body")
            elif j not in rank:
                rank[j] = None
                stack.append((j, iter(graph[j])))
            elif rank[j] is None:
                headers.add(j)
    rows = [" ".join(map(str, (rank[i], int(i in headers), *js))) for i, js in enumerate(graph)]
    return ";".join(rows), len(headers), rank[0]


def validate(arch, files, out):
    data = out / f"{arch}.graphs"
    report = out / f"{arch}-flow.tsv"
    count = blocks = acyclic = pending = 0
    with (out / f"{arch}.tsv").open() as table, data.open("w") as payload, report.open("w") as log:
        inventory = csv.DictReader(table, delimiter="\t")
        print("mir", "line", "body_sha256", "blocks", "headers", "entry_rank", "checked_here",
              sep="\t", file=log)
        for path in files:
            text = path.read_text()
            line, previous = 1, 0
            for pos, sig, body in values.bodies(text):
                line += text.count("\n", previous, pos)
                previous = pos
                row = next(inventory)
                if (row["mir"], int(row["line"]), row["signature"]) != (path.name, line, sig):
                    raise ValueError(("inventory mismatch", path, line))
                graph = list(map(edges, values.instructions(body)))
                encoding, headers, rank = certificate(graph)
                digest = sha256((sig + "\n" + body + "}").encode()).hexdigest()
                print(encoding, file=payload)
                print(path.name, line, digest, len(graph), headers, rank, row["checked_here"],
                      sep="\t", file=log)
                count += 1
                blocks += len(graph)
                acyclic += not headers
                pending += not headers and row["checked_here"] == "0"
        if next(inventory, None) or not count:
            raise ValueError("incomplete graph inventory")
    result = sp.run(["lean", "--run", str(values.here / "Flow.lean"), str(data)],
                    text=True, capture_output=True, timeout=120)
    summary = f"{count} bodies, {blocks} blocks"
    expected = [f"'Flow.{name}' depends on axioms: [propext, Quot.sound]" for name in ("bound", "entry")]
    if result.returncode or result.stderr or result.stdout.splitlines() != [*expected, summary]:
        raise ValueError((result.stdout, result.stderr))
    print(arch, summary, "checked for control flow,", acyclic, "acyclic including", pending,
          "without functional checks")
