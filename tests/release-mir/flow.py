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


def order(graph):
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
    return rank, headers


def effects(block):
    # MIR evaluates the right hand side before storing the destination.
    # Copies, borrows, discriminants and projected updates need a live result.
    result = ""
    for op in block:
        if "_0" not in op:
            continue
        rhs = op.removeprefix("_0 = ")
        for m in re.finditer(r"\b_0\b",rhs):
            before, after = rhs[:m.start()],rhs[m.end():]
            if before.endswith("move ") and after.startswith((";", ",", ")", " as ")):
                result += "m"
            elif (re.search(r"(?:copy |discriminant\()\(*$",before) or
                  (before in ("","(") and " = " in after) or
                  before.endswith((" = &","["))):
                result += "r"
            else:
                raise ValueError(("unexpected result use",op))
        if rhs != op:
            result += "w"
    return result or "-"


def certificate(graph, code):
    rank, headers = order(graph)
    actions = list(map(effects,code))
    # Mark possible arrivals without a live value. A move consumes even
    # an already assigned result, including one on a loop back edge.
    pending, stack = set(), [0]
    for ops, targets in zip(actions, graph):
        if ops.rstrip("r").endswith("m"):
            stack.extend(targets)
    while stack:
        i = stack.pop()
        if i not in pending:
            pending.add(i)
            if "w" not in actions[i]:
                stack.extend(graph[i])
    rows = [" ".join(map(str, (rank[i], int(i in headers), int(i in pending),
            actions[i], int(code[i][-1] == "return;"), *js))) for i, js in enumerate(graph)]
    return ";".join(rows), len(headers), rank[0]


def result_mode(crate, table, sig):
    name = sig.rsplit(" -> ", 1)[-1].removesuffix(" {")
    if name in ("()", "core::fmt::Error") or values.lookup(table, name) == [["unit"]]:
        return "unit"
    # These wrappers have only unit or phantom fields.
    if crate == "rustbox_sys" and name == "Paths":
        if "pub struct Paths(pub(crate) ());" in values.source("crates/rustbox-sys/src/paths.rs"):
            return "unit"
    if crate == "libc" and name == "DIR":
        text = "".join(values.source("platform/libc/src/lib.rs"))
        fields = text.split("pub struct DIR {",1)[1].split("}",1)[0].replace(" ","")
        if fields == "_data:(),_marker:::core::marker::PhantomData<(*mutu8,::core::marker::PhantomPinned)>,":
            return "unit"
    return "value"


def validate(arch, files, out):
    data = out / f"{arch}.graphs"
    report = out / f"{arch}-flow.tsv"
    tables = values.declarations(out / (arch+".types"))
    count = blocks = acyclic = pending = results = 0
    bad = out / f"{arch}-result-negative.graphs"
    mutants = []
    with (out / f"{arch}.tsv").open() as table, data.open("w") as payload, report.open("w") as log:
        inventory = csv.DictReader(table, delimiter="\t")
        print("mir", "line", "body_sha256", "blocks", "headers", "entry_rank", "checked_here", "result_mode",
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
                code = values.instructions(body)
                graph = list(map(edges, code))
                mode = result_mode(path.stem.split("-")[0], tables[path.stem], sig)
                results += mode == "value"
                encoding, headers, rank = certificate(graph, code)
                if not mutants and mode == "value" and code[0][-1] == "return;":
                    # Mutate a real entry block, independently recomputing its annotations.
                    ops = code[0]
                    for change in (["_1 = copy _0;", *ops], [*ops[:-1], "_1 = move _0;", "return;"]):
                        mutants.append("value;" + certificate(graph, [change, *code[1:]])[0])
                digest = sha256((sig + "\n" + body + "}").encode()).hexdigest()
                print(mode, encoding, sep=";", file=payload)
                print(path.name, line, digest, len(graph), headers, rank, row["checked_here"], mode,
                      sep="\t", file=log)
                count += 1
                blocks += len(graph)
                acyclic += not headers
                pending += not headers and row["checked_here"] == "0"
        if next(inventory, None) or not count:
            raise ValueError("incomplete graph inventory")
    command = ["lean", "--run", str(values.here / "Flow.lean")]
    result = sp.run([*command, str(data)],
                    text=True, capture_output=True, timeout=120)
    summary = f"{count} bodies, {blocks} blocks"
    expected = [f"'Flow.{name}' depends on axioms: [propext, Quot.sound]" for name in ("result", "bound", "entry")]
    if result.returncode or result.stderr or result.stdout.splitlines() != [*expected, summary]:
        raise ValueError((result.stdout, result.stderr))
    if len(mutants) != 2:
        raise ValueError("missing result mutation")
    for changed in mutants:
        bad.write_text(changed + "\n")
        run = sp.run([*command, str(bad)], text=True, capture_output=True, timeout=30)
        if run.returncode != 1 or "invalid result use in graph 0" not in run.stderr:
            raise ValueError((run.stdout, run.stderr))
    bad.write_text("\n".join(mutants)+"\n")
    print(arch, results, "result lifetime checks, premature read and consumed result rejected")
    print(arch, summary, "checked for control flow,", acyclic, "acyclic including", pending,
          "without functional checks")
