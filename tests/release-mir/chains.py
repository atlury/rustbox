"""Check call order and intermediate results against the Rust expression tree."""
from collections import Counter
import re
import subprocess as sp

import bindings
from values import bodies, check_lean, declarations, function_contract, instructions, quote, here

closure = re.compile(r"::\{closure#\d+\}\(_1: (?:&(?:mut )?)?\{closure@([^:]+):(\d+:\d+: \d+:\d+)\}")


def sources(reader, paths):
    data = {}
    for line in sp.check_output([reader, "--closures", *sorted(paths)], text = True).splitlines():
        if line.startswith("@"):
            path = line[1:]
            continue
        loc, *fields = line.split("\t")
        data.setdefault((path, loc), []).append(fields)
    return data


def contract(sig, table, spans):
    if m := closure.search(sig):
        rows = spans.get(m.groups(), [])
        if len(rows) != 1:
            return
        row = rows[0]
    elif "closure@" not in sig and (entry := function_contract(sig, table, "$chain")):
        row, _ = entry
    else:
        return
    if not row or not row[-1].startswith("="):
        return
    ops = []
    for arg in row[:-1]:
        if arg.startswith("!"):
            ops.append((arg[1:], []))
        elif arg:
            ops[-1][1].append(arg)
    if ops:
        return ops, row[-1][1:]


def translate(sig, body, table, tables):
    parsed = bindings.linear(sig, body, instructions(body), table, tables, cleanup=False)
    if not parsed:
        return
    regs, operand, steps, start = parsed
    types = dict(re.findall(r"^\s+let (?:mut )?(_\d+): (.*);$", body.partition("    bb0:")[0], re.M))

    def atom(x):
        if re.fullmatch(r"const '(?:[^']|\\.)'", x):
            return x[6:], "char"
        if re.fullmatch(r"const (?:\w+::)+\w+", x):
            return "$"+x[6:], "constant"
        if re.match(r"^<(?:alloc::)?(?:rc::)?Rc<[^;]+> as Deref>::deref\(", x) or re.match(
                r"^<(?:alloc::vec::)?Vec<[^;]+> as DerefMut>::deref_mut\(", x):
            return operand(x[x.index("(")+1:-1])
        return operand(x)

    calls, aliases, targets = [], [], []
    for stmt in steps:
        m = re.fullmatch(r"(_\d+) = (.*);", stmt)
        if not m or m[1] in regs or m[1] == "_1" and start == 2:
            return
        reg, rhs = m.groups()
        try:
            value, ty = atom(rhs)
            aliases.append((len(calls), reg, value))
            regs[reg] = "@"+reg, ty
            continue
        except KeyError:
            pass
        if rhs.startswith("(") and rhs.endswith(")"):
            name, args = "#tuple", rhs[1:-1]
        elif call := re.fullmatch(r"([^()]+)\((.*)\)", rhs):
            name, args = call.groups()
        else:
            return
        xs = [atom(x)[0] for x in args.split(", ")] if args else []
        regs[reg] = "%"+str(len(calls)), types[reg]
        calls.append((name, xs))
        targets.append(reg)
    if "_0" not in regs and not sig.endswith(" -> () {"):
        return
    return calls, regs.get("_0", ("()", None))[0], aliases, targets


def callee(name, op):
    if bindings.action(name, op):
        return True
    if "::" in name:
        ty, method = name.rsplit("::", 1)
        match = re.fullmatch(r"<((?:\w+::)*\w+) as [^()]+>::(\w+)", op)
        if match and method == match[2] and match[1].endswith("::"+ty):
            return True
    return False


def matches(spec, code):
    want, result = spec
    got, out, aliases, _ = code
    if len(got) != len(want) or not all(callee(name, op) for (name, _), (op, _) in zip(want, got)):
        return False
    env = {}

    def resolve(x):
        head, dot, tail = x.partition(".")
        return env.get(head, head)+dot+tail

    for _, reg, source in aliases:
        env["@"+reg] = resolve(source)
    return result == resolve(out) and all(args == list(map(resolve, xs)) for (_, args), (_, xs) in zip(want, got))


def discover(arch, files, out, checked, reader):
    tables = declarations(out/(arch+".types"))
    pending = []
    paths = set()
    for f in files:
        text = f.read_text()
        line, last = 1, 0
        for pos, sig, body in bodies(text):
            line += text.count("\n", last, pos)
            last = pos
            key = f.name, line, sig
            if key in checked:
                continue
            if m := closure.search(sig):
                paths.add(m[1])
            pending.append((key, body, tables[f.stem]))
    spans = sources(reader, paths)
    for key, body, table in pending:
        sig = key[2]
        if spec := contract(sig, table, spans):
            try:
                code = translate(sig, body, table, tables)
            except (IndexError, KeyError):
                code = None
            yield key, spec, code


def theorem(spec, code):
    want, result = spec
    calls, out, aliases, targets = code

    def value(x, mir):
        name, *fields = [x] if x.startswith(('"', "'")) else x.split(".")
        if name.startswith("@_"):
            v = ".reg "+name[2:]
        elif name.startswith("%"):
            n = int(name[1:])
            v = ".reg "+targets[n][1:] if mir else f"v{n}.2"
        else:
            v = (".read " if mir else "read ")+quote(name)
        for field in fields:
            v = (".field" if mir else "get")+f" ({v}) {quote(field)}"
        return "("+v+")"

    # The LHS runs the emitted register assignments. The RHS is a
    # composition of source calls, with no register identifiers.
    instructions, source, events = [], [], []
    state = "s"
    for i in range(len(calls)+1):
        for at, reg, src in aliases:
            if at == i:
                instructions.append(f".copy {reg[1:]} {value(src,True)}")
        if i == len(calls):
            break
        op, operands = calls[i]
        actual = ", ".join(value(x, True) for x in operands)
        instructions.append(f".call {targets[i][1:]} {quote(op)} [{actual}]")
        args = ", ".join(value(x, False) for x in want[i][1])
        source.append(f"let a{i} := [{args}]; let v{i} := f {state} {quote(op)} a{i};")
        events.append(f"({quote(op)}, a{i}, v{i})")
        state = f"v{i}.1"
    prog = ",\n    ".join(instructions)
    expected = "\n    ".join(source)
    return (f"(read : String → V) (get : V → String → V) (s : S) (f : S → String → List V → S × V) :\n"
            f"  run read get f {value(out,True)} (fun _ => none) s [\n    {prog}] =\n"
            f"  ({expected}\n    some ([{', '.join(events)}], {value(result,False)})) := by rfl")


def validate(arch, files, out, checked):
    hits, proofs, counts = {}, {}, Counter()
    reader = out/"reader/debug/release-types"
    for key, spec, code in discover(arch, files, out, checked, reader):
        if not code or not matches(spec, code):
            continue
        kind = "closure" if closure.search(key[2]) else "function"
        claim = theorem(spec, code)
        hits[key] = "chain_"+kind, proofs.setdefault(claim, f"chain{len(proofs)}")
        counts[kind] += 1
    missing = Counter(function = 157, closure = 184) - counts
    if missing:
        raise ValueError(("lost ordered expressions", missing))
    dest = out/(arch+"-chains.lean")
    with dest.open("w") as f:
        print((here / "chains.lean.in").read_text(), file=f)
        for claim, proof in proofs.items():
            f.write(f"theorem {proof} {claim}\n#print axioms {proof}\n")
    check_lean(dest, proofs.values())
    print(arch, len(hits), "ordered expressions", counts, len(proofs), "certificates")
    return hits
