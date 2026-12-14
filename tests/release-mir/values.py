"""Bind release value operations to declarations and Lean certificates."""
import ast
from collections import Counter, defaultdict
from functools import lru_cache
from pathlib import Path
import json
import re
import subprocess as sp

here = Path(__file__).resolve().parent
root = here.parents[1]
quote = json.dumps


def declarations(path):
    data = {}
    for line in path.read_text().splitlines():
        if line.startswith("@"):
            table = data[Path(line[1:]).stem] = defaultdict(list)
            continue
        module, name, *fields = line.split("\t")
        table[module + name].append(fields)
    return data


def lookup(table, name, module=""):
    """Reject ambiguous short names, including imported type aliases."""
    for key in (module + name, name):
        if key in table:
            return table[key]
    hits = [v for k, v in table.items() if k.endswith("::" + name)]
    return hits[0] if len(hits) == 1 else []


@lru_cache(None)
def source(path):
    return (root / path).read_text().splitlines()


def derived(signature):
    hit = re.fullmatch(r"fn ((?:\w+::)*)<impl at ([^:]+):(\d+):(\d+): \3:(\d+)>::"
                       r"(clone|eq|fmt|assert_fields_are_eq)\(_1: &(.*)\) -> (.+) \{", signature)
    if not hit:
        return
    module, path, line, first, last, method, ty, result = hit.groups()
    receiver = ty.split(", _2:")[0]
    if (ty, result) != {
        "clone": (receiver, receiver), "eq": (receiver + ", _2: &" + receiver, "bool"),
        "fmt": (receiver + ", _2: &mut Formatter<'_>", "Result<(), core::fmt::Error>"),
        "assert_fields_are_eq": (receiver, "()")}[method]:
        return
    trait = {"clone": "Clone", "eq": "PartialEq", "fmt": "Debug", "assert_fields_are_eq": "Eq"}[method]
    token = source(path)[int(line)-1][int(first)-1:int(last)-1]
    if token.split("::")[-1] != trait:
        return
    return module, receiver.split("<")[0], method


def bodies(text):
    for match in re.finditer(r"^(fn [^\n]+ \{)\n(.*?)^}", text, re.M | re.S):
        header, body = match.groups()
        yield match.start(), header, body


def instructions(body):
    prefix, sep, suffix = body.partition("    bb0: {")
    if not sep or any(not l.strip().startswith(("let ", "debug ", "scope ", "}"))
                      for l in prefix.splitlines() if l.strip()):
        return []
    rows = []
    start = 0
    code = sep + suffix
    for block in re.finditer(r"    bb(\d+): \{\n(.*?)    \}\n+", code, re.S):
        if block.start() != start or int(block[1]) != len(rows):
            return []
        start = block.end()
        rows.append([s for s in map(str.strip, block[2].splitlines())
                     if not re.fullmatch(r"Storage(?:Live|Dead)\(_\d+\);", s)])
    return rows if start == len(code) else []


def constructor(sig, graph):
    head = re.fullmatch(r"fn ((?:\w+::)*[A-Z]\w*)\((.*)\) -> (.+) \{", sig)
    if not head or len(graph) != 1 or len(graph[0]) != 2 or graph[0][1] != "return;":
        return
    name, args, result = head.groups()
    argnums = re.findall(r"(?:^|, )_(\d+): ", args)
    n = len(argnums)
    if argnums != list(map(str, range(1, n+1))) or not n:
        return
    ty = result.split("<")[0]
    if not (name == ty or name.rpartition("::")[0] == ty):
        return
    hit = re.fullmatch(r"_0 = ((?:\w+::)*\w+)(?:::<.+>)?(::\w+)?\((move _\d+(?:, move _\d+)*)\);", graph[0][0])
    if hit:
        label = hit[1] + (hit[2] or "")
        slots = [int(i)-1 for i in re.findall(r"_(\d+)", hit[3])]
        return "ctor", f".ctor {quote(name)} {n}", f".build {quote(label)} {slots}"


def read(sig, graph, table, text, paired):
    if not graph:
        return
    if paired:
        return constructor(sig, graph)
    if "closure@" in sig:
        return byte_predicate(sig, graph)
    info = derived(sig)
    if not info:
        return
    module, ty, method = info
    if method == "assert_fields_are_eq" and graph == [["return;"]] and sig.endswith(") -> () {"):
        return "marker", ".marker", ".retUnit"
    if method == "clone" and graph in ([["_0 = copy (*_1);", "return;"]],
                                       [["_0 = no_retag copy (*_1);", "return;"]]):
        return "clone", ".clone", ".copySelf"
    decl = lookup(table, ty, module)
    if not decl:
        return
    if all(len(v) == 3 and v[2] == "unit" for v in decl):
        if method == "eq" and len(graph) == 1:
            hit = re.fullmatch(r"_3 = discriminant\(\(\*_(1|2)\)\); _4 = discriminant\(\(\*_(1|2)\)\); "
                               r"_0 = Eq\(copy _3, copy _4\); return;", " ".join(graph[0]))
            if hit:
                return "tags", ".tags", ".compare " + " ".join("false" if x == "1" else "true" for x in hit.groups())
        if method == "fmt":
            return enum_debug(decl, graph)
    if len(decl) == 1 and len(decl[0]) == 1:
        fields = decl[0][0].split()
        if method == "fmt":
            return record_debug(sig, ty.split("::")[-1], fields, graph, text)
        if method == "eq":
            return record_equal(len(fields)-1, graph)


def scan(path, table, controls):
    text = path.read_text()
    functions = list(bodies(text))
    counts = Counter(sig for _, sig, _ in functions)
    line, previous = 1, 0
    for i, (offset, sig, body) in enumerate(functions):
        line += text.count("\n", previous, offset)
        previous = offset
        is_ctfe = text[:offset].endswith("// MIR FOR CTFE\n")
        # A single macro expansion span can generate many impls with the
        # same printed name. Bind constants to the enclosing function only.
        end = functions[i+1][0] if i+1 < len(functions) else len(text)
        result = read(sig, instructions(body), table, text[offset:end], counts[sig] == 2)
        if result and result[0] not in controls:
            changed = perturb(result, sig, body, table, text[offset:end], counts[sig] == 2)
            if changed:
                controls[result[0]] = changed
        yield line, sig, is_ctfe, result


def pairs(xs):
    return "[" + ",".join(f"({a},{b})" for a, b in xs) + "]"


def enum_debug(decl, graph):
    n = len(decl)
    if (not all(tag for _,tag,_ in decl) or len(graph) != n+4 or len(graph[0]) != 2
            or graph[0][0] != "_4 = discriminant((*_1));" or graph[1] != ["unreachable;"]
            or graph[-2:] != [[f"_0 = Formatter::<'_>::write_str(move _2, move _3) -> [return: bb{n+3}, unwind unreachable];"], ["return;"]]):
        return
    branch = re.fullmatch(r"switchInt\(move _4\) -> \[((?:\d+: bb\d+, )+)otherwise: bb1\];", graph[0][1])
    if not branch:
        return
    actual = []
    for tag, block in re.findall(r"(\d+): bb(\d+)", branch[1]):
        if not 2 <= int(block) < n+2:
            return
        name = re.fullmatch(r'_3 = const "(\w+)"; goto -> bb'+str(n+2)+r";", " ".join(graph[int(block)]))
        if not name:
            return
        actual.append((int(tag),quote(name[1])))
    expected = sorted((int(tag),quote(name)) for name,tag,_ in decl)
    return "enum_debug", ".variants " + pairs(expected), ".dispatch " + pairs(sorted(actual))


def promoted(sig, text):
    label = sig.split("(",1)[0][3:] + "::promoted[0]"
    hits = list(re.finditer("^const " + re.escape(label) + r": &\[&str; \d+\] = \{\n(.*?)^}", text, re.M | re.S))
    if len(hits) != 1:
        return
    blocks = instructions(hits[0][1])
    if len(blocks) != 1 or blocks[0][-2:] != ["_0 = &_1;", "return;"]:
        return
    names = {}
    for line in blocks[0][:-3]:
        if m := re.fullmatch(r'(_\d+) = const "(\w+)";', line):
            names[m[1]] = m[2]
        elif m := re.fullmatch(r'(_\d+) = &\(\*(_\d+)\);', line):
            names[m[1]] = names[m[2]]
        else:
            return
    if a := re.fullmatch(r"_1 = \[(.*)\];", blocks[0][-3]):
        result = []
        for arg in a[1].split(", "):
            if m := re.fullmatch(r'const "(\w+)"', arg):
                result.append(m[1])
            elif m := re.fullmatch(r'move (_\d+)', arg):
                result.append(names[m[1]])
            else:
                return
        return result


def record_debug(sig, name, fields, graph, text):
    if len(graph) != 2 or graph[1] != ["return;"]:
        return
    style, *labels = fields
    if style == "unit":
        m = re.fullmatch(r"""_0 = Formatter::<'_>::write_str\(move _2, const "(\w+)"\) -> \[return: bb1, unwind unreachable\];""", " ".join(graph[0]))
        if m:
            return "unit_debug", f".unitName {quote(name)}", f".literal {quote(m[1])}"
        return
    call = re.fullmatch(r"""_0 = Formatter::<'_>::debug_(tuple|struct)_field([1-5]|s)_finish\(move _2, const "(\w+)", (.+)\) -> \[return: bb1, unwind unreachable\];""", graph[0][-1])
    if not call:
        return
    # Track borrowed projections through reborrows and Debug coercions.
    refs, debug, arrays, strings = {}, {}, {}, {}
    for line in graph[0][:-1]:
        if m := re.fullmatch(r"(_\d+) = &\(\(\*_1\)\.(\d+): .+\);", line):
            refs[m[1]] = int(m[2])
        elif m := re.fullmatch(r"(_\d+) = &(_\d+);", line):
            if m[2] in refs:
                refs[m[1]] = refs[m[2]]
            elif m[2] in arrays:
                arrays[m[1]] = arrays[m[2]]
            else:
                return
        elif m := re.fullmatch(r"(_\d+) = copy (_\d+) as &dyn core::fmt::Debug \(PointerCoercion\(Unsize, Implicit\)\);", line):
            debug[m[1]] = refs[m[2]]
        elif m := re.fullmatch(r"(_\d+) = \[(copy _\d+(?:, copy _\d+)*)\];", line):
            arrays[m[1]] = [debug[x] for x in re.findall(r"_\d+", m[2])]
        elif m := re.fullmatch(r"(_\d+) = copy (_\d+) as &\[&dyn core::fmt::Debug\] \(PointerCoercion\(Unsize, Implicit\)\);", line):
            arrays[m[1]] = arrays[m[2]]
        elif m := re.fullmatch(r"(_\d+) = const <.+ as core::fmt::Debug>::fmt::promoted\[0\] as &\[&str\] \(PointerCoercion\(Unsize, Implicit\)\);", line):
            owner = line.split("const <",1)[1].split(" as core::fmt::Debug>")[0].split("<")[0]
            if owner.split("::")[-1] != name:
                return
            strings[m[1]] = promoted(sig, text)
        else:
            return
    kind = "named" if call[1] == "struct" else "tuple"
    args = call[4].split(", ")
    if call[2] == "s":
        if kind != "named" or len(args) != 2 or not all(re.fullmatch(r"move _\d+", s) for s in args):
            return
        printed, indexes = strings[args[0][5:]], arrays[args[1][5:]]
        if not printed or len(printed) != len(indexes):
            return
    else:
        n = int(call[2])
        if kind == "named":
            if not all(re.fullmatch(r'const "\w+"', s) for s in args[::2]):
                return
            printed, args = [s[7:-1] for s in args[::2]], args[1::2]
        else:
            printed = list(map(str,range(n)))
        if len(args) != n or len(printed) != n or not all(re.fullmatch(r"move _\d+", s) for s in args):
            return
        indexes = [debug[s[5:]] for s in args]
    spec = f".record .{style} {quote(name)} {quote(labels)}"
    plan = f".debug .{kind} {quote(call[3])} " + pairs(zip(map(quote,printed), indexes))
    return "record_debug", spec, plan


def generate(deps, table, dest):
    results, proofs, ctfe, controls = {}, {}, set(), {}
    for path in sorted(deps.glob("*.mir")):
        for line, sig, constant, result in scan(path, table[path.stem], controls):
            key = path.name, line, sig
            if constant:
                ctfe.add(key)
            if result:
                family, spec, code = result
                proof = proofs.setdefault((spec, code), f"value_{len(proofs)}")
                results[key] = family, proof
    with dest.open("w") as out:
        out.write((root / "proofs/ValueMir.lean").read_text())
        out.write("\nnamespace Checked\nopen ValueMir\nset_option autoImplicit false\n")
        for (s, c), name in proofs.items():
            if s.startswith(".recordEq "):
                out.write(f"theorem {name} {{α β : Type}} (x : Input α β) : run x ({c}) = expected x ({s}) := "
                          "compareAll _ _ (by decide +kernel) x\n")
                continue
            out.write(f"theorem {name} {{α β : Type}} (x : Input α β) (h : wellFormed x ({s})) :\n"
                      f"    run x ({c}) = expected x ({s}) := sound _ _ (by rfl) x h\n")
        if set(controls) != {"byte", "record_debug", "ctor", "tags", "enum_debug"}:
            raise ValueError(("missing negative tests", controls))
        for kind, (spec, code, args) in controls.items():
            name = "value_" + kind
            proofs[spec, code] = name
            out.write(f"theorem {name} : let x : Input Nat Nat := ⟨0,0,{args},id,Bool.toNat,fun _ => false,fun _ => 0⟩\n"
                      f"    run x ({code}) ≠ expected x ({spec}) := by decide +kernel\n")
        for name in proofs.values():
            out.write(f"#print axioms {name}\n")
        out.write("end Checked\n")
    return results, proofs, ctfe


def byte_predicate(sig, graph):
    hit = re.search(r"::\{closure#\d+\}\(_1: &mut \{closure@([^:]+):(\d+):(\d+): \2:(\d+)\}, _2: &u8\) -> bool \{$", sig)
    if not hit:
        return
    path, line, first, last = hit.groups()
    row = source(path)[int(line)-1]
    arg = re.fullmatch(r"\|&?(\w+)\|", row[int(first)-1:int(last)-1])
    if not arg:
        return
    expr = row[int(last)-1:].lstrip()
    if expr.startswith(arg[1]+".is_ascii_digit())"):
        if graph == [["_0 = core::num::<impl u8>::is_ascii_digit(move _2) -> [return: bb1, unwind unreachable];"], ["return;"]]:
            return "digit", ".digit", ".asciiDigit"
        return
    if not arg[0].startswith("|&"):
        return
    literal = re.match(arg[1] + r""" (==|!=) (b'(?:[^'\\]|\\[nrt0\\'"]|\\x[0-9a-fA-F]{2})'|[0-9]+)\s*[,)]""", expr)
    if not literal or len(graph) != 1:
        return
    raw = literal[2]
    if raw.startswith("b"):
        # Only Rust ASCII byte literals, with the shared escape subset above.
        n = ast.literal_eval(raw)[0]
    else:
        n = int(raw)
    op = re.fullmatch(r"_3 = copy \(\*_2\); _0 = (Eq|Ne)\(copy _3, const (\d+)_u8\); return;", " ".join(graph[0]))
    if op and n < 256 and int(op[2]) < 256:
        return "byte", f".byteTest {str(literal[1]=='==').lower()} {n}", f".cmpByte {str(op[1]=='Eq').lower()} {op[2]}"


def validate(arch, deps, out, types):
    names = out / (arch + ".types")
    with names.open("w") as file:
        sp.run([str(types), *sorted(deps.parent.joinpath("declarations").glob("*.rs"))], stdout=file, check=True)
    proof = out / (arch + "-values.lean")
    results, proofs, ctfe = generate(deps, declarations(names), proof)
    result = sp.run(["lean", "-j3", "-M2300", str(proof)], capture_output=True, text=True, timeout=180)
    log = proof.with_suffix(".log")
    log.write_text(result.stdout + result.stderr)
    if result.returncode or result.stderr or "warning:" in result.stdout:
        raise ValueError(log)
    uses = re.findall(r"'Checked\.(value_\w+)' (?:depends on axioms: \[([^\]]*)\]|does not depend on any axioms)", result.stdout)
    if [name for name, _ in uses] != list(proofs.values()) or any(
            set(ax.split(", ")) - {"", "propext", "Quot.sound", "Classical.choice"} for _, ax in uses):
        raise ValueError(("incomplete or untrusted proof", log))
    counts = Counter(f for f, _ in results.values())
    # Coverage can grow. A lost family cannot be offset by a gain in another.
    floor = Counter(ctor=1232, clone=715 + int(arch == "x86_64"), marker=345,
                    tags=180, record_eq=123, record_debug=487, unit_debug=28,
                    enum_debug=60, byte=293, digit=30)
    if floor - counts:
        raise ValueError(("value proof coverage decreased", floor - counts))
    print(arch, len(proofs)-5, "value certificates and five witnesses for", len(results), "MIR bodies", counts)
    return results, ctfe


def perturb(result, sig, body, table, text, paired):
    """Change MIR, translate it again and require observable disagreement."""
    kind, spec, _ = result
    args = "[]"
    if kind == "ctor" and spec.endswith(" 2"):
        edited = body.replace("(move _1, move _2);", "(move _2, move _1);")
        args = "[1,2]"
    elif kind == "byte":
        edited = body.replace("Eq(copy _3,", "Ne(copy _3,")
    elif kind == "tags":
        edited = body.replace("discriminant((*_2))", "discriminant((*_1))")
    elif kind == "record_debug":
        edited = body.replace("((*_1).1:", "((*_1).0:")
    elif kind == "enum_debug" and spec.startswith(".variants [(0,"):
        edited = re.sub(r'_3 = const "\w+";', '_3 = const "Wrong";', body)
    else:
        return
    if edited == body:
        return
    family, expected, bad = read(sig, instructions(edited), table, text, paired)
    if family != kind or spec != expected:
        raise ValueError("mutation changed contract")
    return spec, bad, args


def record_equal(n, graph):
    """Follow successful field comparisons and require every miss to return false."""
    if not n:
        if graph == [["_0 = const true;", "return;"]]:
            return "record_eq", ".recordEq 0", ".chain []"
        return
    seen, order = set(), []

    def terminal(tail, want_false, path=frozenset()):
        if want_false and tail and tail[0] == "_0 = const false;":
            return terminal(tail[1:], False, path)
        if len(tail) == 1 and (jump := re.fullmatch(r"goto -> bb(\d+);", tail[0])):
            block = int(jump[1])
            if block in path:
                return False
            seen.add(block)
            return terminal(graph[block], want_false, path | {block})
        return not want_false and tail == ["return;"]

    index = 0
    while index not in seen:
        seen.add(index)
        row = graph[index]
        if len(row) < 3:
            return
        a = re.fullmatch(r"(_\d+) = (copy |&)\(\(\*_1\)\.(\d+): (.+)\);", row[0])
        b = re.fullmatch(r"(_\d+) = (copy |&)\(\(\*_2\)\.(\d+): (.+)\);", row[1])
        if not a or not b or a[1] == b[1] or a.groups()[1:] != b.groups()[1:]:
            return
        order.append(int(a[3]))
        if a[2] == "copy ":
            op = re.fullmatch(r"(_\d+) = Eq\(move (_\d+), move (_\d+)\);", row[2])
            tail = row[3:]
        else:
            op = re.fullmatch(r"(_\d+) = <.+ as PartialEq>::eq\(move (_\d+), move (_\d+)\) -> "
                              r"\[return: bb(\d+), unwind unreachable\];", row[2])
            if not op or len(row) != 3 or int(op[4]) in seen:
                return
            seen.add(int(op[4]))
            tail = graph[int(op[4])]
        if not op or (op[2],op[3]) != (a[1],b[1]):
            return
        if op[1] == "_0":
            if terminal(tail, False) and len(seen) == len(graph):
                return "record_eq", f".recordEq {n}", f".chain {order}"
            return
        step = re.fullmatch(r"switchInt\(move (_\d+)\) -> \[0: bb(\d+), otherwise: bb(\d+)\];", " ".join(tail))
        if not step or step[1] != op[1] or not terminal(["goto -> bb" + step[2] + ";"], True):
            return
        index = int(step[3])
