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
    return ops, row[-1][1:]


def translate(sig, body, table, tables, widths=None):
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
        elif cast := re.fullmatch(r"(.+) as ("+bindings.scalar+r"|char) \(IntToInt\)", rhs):
            name, args = "as_"+cast[2], cast[1]
        elif call := re.fullmatch(r"([^()]+)\((.*)\)", rhs):
            name, args = call.groups()
        else:
            return
        operands = [atom(x) for x in args.split(", ")] if args else []
        xs = [x for x, _ in operands]
        if widths is not None:
            widths.append(([ty.lstrip("&").removeprefix("mut ") for _, ty in operands], types[reg]))
        regs[reg] = "%"+str(len(calls)), types[reg]
        calls.append((name, xs))
        targets.append(reg)
    if "_0" not in regs and not sig.endswith(" -> () {"):
        return
    return calls, regs.get("_0", ("()", None))[0], aliases, targets


def callee(name, op):
    if name == op or bindings.action(name, op):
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


def discover(arch, files, out, checked, reader, typed=False):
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
                widths = []
                code = translate(sig, body, table, tables, widths)
            except (IndexError, KeyError):
                code = None
            yield (key, spec, code, widths) if typed else (key, spec, code)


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


def arithmetic(spec, code, widths):
    """Compare the raw result bits with the source formula in natural numbers."""
    ops = {"Add": "+", "Sub": "-", "Mul": "*", "BitAnd": "&&&", "BitOr": "|||",
           "BitXor": "^^^", "Shl": "<<<", "Shr": ">>>",
           "Eq": "=", "Ne": "≠", "Ge": "≥", "Gt": ">", "Le": "≤", "Lt": "<"}
    if not widths or not all(name in ops or name.startswith("as_") for name, _ in code[0]):
        return
    inputs = {}

    def bits(t):
        if t in ("usize", "isize"):
            return 64
        if t == "char":
            return 32
        if re.fullmatch(bindings.scalar, t):
            return int(t[1:])
        raise KeyError(t)

    def side(calls, out, aliases, mir):
        env = {}
        for _, reg, origin in aliases:
            head, dot, tail = origin.partition(".")
            env["@"+reg] = env.get(head, head)+dot+tail

        def value(x, ty):
            head, dot, tail = x.partition(".")
            x = env.get(head, head)+dot+tail if head.startswith("@") else x
            if x.startswith("%"):
                return env[x]
            if x in ("true", "false"):
                return x
            if ty == "bool":
                return inputs.setdefault((x, "Bool"), "v"+str(len(inputs)))
            if ty == "constant" and x.startswith("$u") and x.endswith("::MAX"):
                ty = x[1:].split("::")[0]
                x = str(2**bits(ty)-1)
            w = bits(ty)
            if len(x) == 3 and x[0] == x[-1] == "'":
                x = str(ord(x[1]))
            if x.isdecimal():
                if int(x) >= 2**w:
                    raise KeyError(x)
                return f"(BitVec.ofNat {w} {x})" if mir else x
            name = inputs.setdefault((x, "BitVec "+str(w)), "v"+str(len(inputs)))
            return name if mir else name+".toNat"

        for i, ((op, args), (tys, result)) in enumerate(zip(calls, widths)):
            xs = [value(x, t) for x, t in zip(args, tys)]
            x = xs[0]
            if op.startswith("as_"):
                w = bits(result)
                if tys[0].startswith("i") and w > bits(tys[0]):
                    raise KeyError(op)
                e = f"(BitVec.setWidth {w} {x})" if mir else f"({x} % 2^{w})"
            else:
                y = xs[1]
                if op in ("Lt", "Gt", "Le", "Ge", "Shr") and tys[0].startswith("i"):
                    raise KeyError(op)
                if op in ("Shl", "Shr"):
                    y = f"({y}{'.toNat' if mir else ''} % {bits(result)})"
                symbol = ops[op]
                if tys[0] == "bool":
                    symbol = {"BitOr": "||", "BitAnd": "&&"}.get(op, symbol)
                e = f"({x} {symbol} {y})"
                if op in bindings.relation.values():
                    e = f"(decide {e})"
                elif not mir and op in ("Add", "Sub", "Mul", "Shl"):
                    w = bits(result)
                    if op == "Sub":
                        e = f"(2^{w} - {y} + {x})"
                    e = f"({e} % 2^{w})"
            env["%"+str(i)] = e
        result = env[env[out] if out.startswith("@") else out]
        return result+".toNat" if mir and widths[-1][1] != "bool" else result

    try:
        lhs = side(*code[:3], True)
        rhs = side(*spec, [], False)
    except KeyError:
        return
    params = " ".join(f"({v} : {ty})" for (_, ty), v in inputs.items())
    return f"{params} : {lhs} = {rhs} := by\n  bit_formula"


def validate(arch, files, out, checked):
    hits, proofs, counts, formulas = {}, {}, Counter(), []
    reader = out/"reader/debug/release-types"
    for key, spec, code, widths in discover(arch, files, out, checked, reader, True):
        if not code or not matches(spec, code):
            continue
        kind = "closure" if closure.search(key[2]) else "function"
        claim = theorem(spec, code)
        hits[key] = "chain_"+kind, proofs.setdefault(claim, f"chain{len(proofs)}")
        counts[kind] += 1
        if formula := arithmetic(spec, code, widths):
            proof = proofs.setdefault(formula, f"bits_{len(proofs)}")
            formulas.append((*key[:2], hits[key][1], proof))
            counts["arithmetic"] += 1
    with (out/(arch+"-chain-bits.tsv")).open("w") as table:
        print("mir", "line", "trace", "formula", sep="\t", file=table)
        for row in formulas:
            print(*row, sep="\t", file=table)
    extra = int(arch == "x86_64")
    missing = Counter(function=256, closure=357+extra, arithmetic=49+extra) - counts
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
