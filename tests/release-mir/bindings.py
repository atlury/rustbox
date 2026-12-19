"""Read straight-line function and closure operands independently from Rust and MIR."""
import re
from collections import Counter
from fragments import byte_literal, literal, literal_text, mir_text, octets
from values import bodies, check_lean, declarations, function_contract, instructions, lookup, quote, source

# Project values, ignoring borrow depth under Rust's reference semantics.
# Argument roots use their source position. Captures use rustc's debug names.
atom = rf"(?:{byte_literal}|{literal_text}|[&*]*(?:mut )?[\w.]+)"
relation = {"==":"Eq", "!=":"Ne", "<":"Lt", ">":"Gt", "<=":"Le", ">=":"Ge"}
scalar = r"[iu](?:8|16|32|64|128|size)"


def expression(sig):
    span = re.search(r"::\{closure#\d+\}\(_1: (?:&(?:mut )?)?\{closure@([^:]+):(\d+):(\d+): \2:(\d+)\}", sig)
    if not span:
        return
    path, row, start, end = span.groups()
    line = source(path)[int(row)-1]
    pattern = line[int(start)-1:int(end)-1].removeprefix("move ")
    if not re.fullmatch(r"\|[^|]*\|", pattern):
        return
    expr = line[int(end)-1:].strip()
    params = pattern[1:-1].lstrip("&")
    if "(" in params[1:] or "@" in params or "mut " in params:
        return
    env = {}
    if params.startswith("(") and params.endswith(")"):
        for j, name in enumerate(params[1:-1].split(",")):
            env[name.strip().lstrip("&")] = f"arg0.{j}"
    elif params:
        for j, name in enumerate(params.split(",")):
            env[name.split(":")[0].strip().lstrip("&")] = f"arg{j}"

    def value(raw):
        name = raw.lstrip("*&").removeprefix("mut ")
        if re.fullmatch(byte_literal, name):
            return str(literal(name))
        if re.fullmatch(r"(?:0[xob][\da-fA-F_]+|[\d_]+)(?:"+scalar+")?", name) and name != "_":
            return str(int(re.sub(scalar+"$", "", name), 0))
        if name in ("true", "false") or re.fullmatch(literal_text, name):
            return name
        root, dot, fields = name.partition(".")
        return env.get(root, "$"+root) + dot + fields

    return expr, value


def rust(sig):
    if not (pair := expression(sig)):
        return
    expr, value = pair
    terminal = r"\s*[,);}]"
    if m := re.match(rf"({atom})(\.len\(\))? (==|!=|>=|<=|>|<) ({atom})" + terminal, expr):
        return relation[m[3]], [value(m[1]) + ("#len" if m[2] else ""), value(m[4])]
    if m := re.match(r"(Ok|Some)\(\(\)\)" + terminal, expr):
        return m[1], ["()"]
    args = rf"({atom}(?:, *{atom})*)?"
    method = r"(?:(\w+(?:\.\w+)*)\.)?([\w:]+)(?:::<\w+>)?"
    tail = r"(?:\.(ok|is_ok|is_err|is_some|is_none)\(\))?"
    if m := re.match(rf"{method}\({args}\)" + tail + terminal, expr.removeprefix("!")):
        if expr.startswith("!") and m[4]:
            return
        items = ([value(m[1])] if m[1] else [])
        if m[3]:
            items.extend(value(a) for a in re.split(", *", m[3]))
        adapter = "not" if expr.startswith("!") else m[4]
        return m[2] + ("@"+adapter if adapter else ""), items
    if m := re.match(rf"\(({atom}(?:, *{atom})+)\)" + terminal, expr):
        return "#tuple", [value(a) for a in re.split(", *",m[1])]
    if m := re.match(rf"({atom})" + terminal, expr):
        return "#value", [value(m[1])]


def declared(sig, table):
    if entry := function_contract(sig, table, "$expr"):
        row, _ = entry
        return row[0], row[1:]


def crate_layouts(tables):
    # Artifact names have a build hash. MIR field types use the crate name.
    layouts = {}
    for artifact, table in tables.items():
        name = artifact.partition("-")[0]
        layouts[name] = table if name not in layouts else {}
    return layouts


def captures(body):
    return re.findall(r"^    debug (\w+) => (?:\(\*)?(\((?:\(\*_1\)|_1)\.(\d+): (.+?)\))\)?;$",
                      body.partition("    bb0:")[0], re.M)


def imported(table, tables, owner):
    # Resolve an unqualified record only if every explicit import agrees,
    # following local re-exports through their actual module declarations.
    targets = set()
    for path, in table.get("$import"+owner, []):
        seen = set()
        while path.startswith("crate::"):
            module, _, name = path[7:].rpartition("::")
            use = table.get("$use"+module+"::/"+name, [])
            if path in seen or len(use) != 1:
                return []
            seen.add(path)
            path = use[0][0]
        targets.add(path)
    if len(targets) != 1:
        return []
    crate, _, name = targets.pop().partition("::")
    return tables.get(crate, {}).get(name, [])


def operands(sig, body, table, tables, imports=False):
    # Register bindings carry both the origin and the projected Rust type.
    closure = "closure@" in sig
    args = sig.split("}, ",1)[-1] if closure else sig.split("(",1)[1]
    start = 2 if closure else 1
    # A callback type may itself contain one or more function arrows.
    depth = 1
    for end, ch in enumerate(args):
        depth += (ch == "(") - (ch == ")")
        if depth == 0:
            args = args[:end]
            break
    regs = {i:(f"arg{int(i[1:])-start}", ty) for i,ty in
            re.findall(r"(_\d+): (.*?)(?=, _\d+: |$)", args) if int(i[1:]) >= start}
    for name, place, _, ty in captures(body):
        if closure:
            regs[place] = "$"+name.replace("__","."), ty

    def place(p):
        if p in regs:
            return regs[p]
        if p.startswith("(*") and p.endswith(")"):
            return place(p[2:-1])
        m = re.fullmatch(r"\((.+)\.(\d+): (.+)\)", p)
        if not m:
            raise KeyError(p)
        root, ty = place(m[1])
        owner = ty.lstrip("&").removeprefix("mut ").split("<")[0]
        label = m[2]
        if not owner.startswith("("):
            crate, sep, short = owner.partition("::")
            # A local module can share its name with a binary (e.g. m4).
            if owner == "PosixAclEntry" and "/ports/acl_tools.rs:" in sig:
                layout = lookup(tables["rustbox_primitive_core"], "acl_xattr::PosixAclEntry")
            elif owner in ("SectionHeader", "ProgramHeader", "Dyn") and not lookup(table, owner) and any(
                    path in sig for path in ("/ports/file_cmd.rs:", "crates/rustbox-core/src/symbols.rs:",
                                             "applets/primitives/src/helpers.rs:", "applets/readelf/src/lib.rs:")):
                layout = lookup(tables["elf"], owner)
            elif sep and owner not in table and crate in tables:
                layout = lookup(tables[crate], short)
            else:
                layout = lookup(table, owner)
                if imports and not sep and not layout:
                    layout = imported(table, tables, owner)
            if len(layout) != 1 or len(layout[0]) != 1:
                raise KeyError(owner)
            label = layout[0][0].split()[1:][int(label)]
        return root+"."+label, m[3]

    def operand(s):
        if s == "const ()":
            return "()", "unit"
        if m := re.fullmatch(r"(.+) as &\[[^;]+\] \(PointerCoercion\(Unsize, Implicit\)\)", s):
            return operand(m[1])
        if m := re.fullmatch(r"<(?:alloc::vec::)?Vec<.+> as Deref>::deref\((.+)\)|"
                             r"<(?:alloc::string::)?String as Deref>::deref\((.+)\)", s):
            return operand(m[1] or m[2])
        if m := re.fullmatch(r"const (-?\d+)_("+scalar+r")", s):
            return m.groups()
        if re.fullmatch(r"const b"+mir_text, s):
            plain = s[6:].replace("\\'", "'")
            if re.fullmatch(literal_text, plain) and octets(plain) == octets(s[6:]):
                return plain, "literal"
        if re.fullmatch(r"const (?:true|false|"+literal_text+r")", s):
            return s[6:], "literal"
        if m := re.fullmatch(r"(?:(?:no_retag )?copy |move |&(?:mut )?)(.+)", s):
            return place(m[1])
        raise KeyError(s)

    return regs, operand, start


def linear(sig, body, graph, table, tables, cleanup=True, imports=False):
    regs, operand, start = operands(sig, body, table, tables, imports)
    steps = []
    for i, block in enumerate(graph):
        if not block:
            return
        if i == len(graph)-1:
            if block[-1] != "return;":
                return
            steps.extend(block[:-1])
        else:
            edge = f" -> [return: bb{i+1}, unwind unreachable];"
            if not block[-1].endswith(edge):
                return
            last = block[-1][:-len(edge)]
            # Assume ordinary cleanup after producing the result.
            if cleanup and re.fullmatch(r"drop\(_\d+\)", last) and any(i.startswith("_0 = ") for i in steps):
                if len(block) != 1:
                    return
                continue
            steps.extend(block[:-1]+[last+";"])
    if steps:
        return regs, operand, steps, start


def mir(sig, body, graph, table, tables, convert=False):
    inputs = linear(sig, body, graph, table, tables)
    if not inputs:
        return
    regs, operand, steps, start = inputs
    adapter = ""
    if convert and len(steps) > 1 and (end := re.fullmatch(
        r"_0 = (Not|(?:core::result::)?Result::<.+>::(?:is_ok|is_err|ok)|"
        r"(?:core::option::)?Option::<.+>::(?:is_none|is_some))\((?:move|copy) (_\d+)\);", steps[-1])):
        label = end[1].split("::")[-1].lower()
        reg = end[2]
        steps.pop()
        if label.startswith("is_"):
            borrow = re.fullmatch(reg+r" = &(_\d+);", steps.pop())
            if not borrow:
                return
            reg = borrow[1]
        if not steps or not steps[-1].startswith(reg+" = "):
            return
        steps[-1] = "_0"+steps[-1][len(reg):]
        adapter = "@"+label
    aliases = []
    for ins in steps[:-1]:
        if ins.startswith("// DBG: "):
            continue
        m = re.fullmatch(r"(_\d+) = (.+);", ins)
        if not m or m[1] in regs or int(m[1][1:]) < start:
            return
        if n := re.fullmatch(r"(?:PtrMetadata|(?:alloc::vec::)?Vec::<u8>::len)\((.+)\)", m[2]):
            val, ty = operand(n[1])
            if ty.lstrip("&") not in ("[u8]", "str", "Vec<u8>", "alloc::vec::Vec<u8>"):
                return
            regs[m[1]] = val+"#len", "usize"
        else:
            origin, ty = operand(m[2])
            aliases.append((m[1], origin))
            regs[m[1]] = "@"+m[1], ty
    op = re.fullmatch(r"_0 = (.+);", steps[-1])
    if not op:
        return
    if m := re.fullmatch(r"([\w:]+?)(?:::<[^>]+>)? \{ (.+) \}", op[1]):
        pairs = [x.split(": ",1) for x in m[2].split(", ")]
        if adapter or any(len(pair) != 2 for pair in pairs):
            return
        return "#"+m[1], [(k,operand(v)[0]) for k,v in pairs], aliases
    if m := re.fullmatch(r"([^()]+)\((.*)\)", op[1]):
        action = m[1]
        if action in relation.values():
            action = "scalar:" + action
        xs = m[2].split(", ") if m[2] else []
    elif op[1].startswith("(") and op[1].endswith(")"):
        action, xs = "#tuple", op[1][1:-1].split(", ")
    else:
        action, xs = "#value", [op[1]]
    args = [operand(x) for x in xs]
    if action.startswith("scalar:") and not all(re.fullmatch(scalar, ty.lstrip("&").removeprefix("mut ")) for _,ty in args):
        return
    return action+adapter, [x for x,_ in args], aliases


def action(name, actual):
    # rustc resolves the receiver, generic arguments and shortened paths.
    while stripped := re.search(r"::<[^<>]*>", actual):
        actual = actual[:stripped.start()] + actual[stripped.end():]
    if "@" in name or "@" in actual:
        fn, _, spec = name.partition("@")
        callee, _, op = actual.partition("@")
        if spec in conversions and op in conversions and action(fn, callee) == "invoke":
            if spec != op:
                raise ValueError(("wrong result conversion", name, actual))
            return "convert"
        return
    if name in relation.values():
        if actual == "scalar:"+name:
            return "test"
        if actual.endswith("::"+name.lower()) and " as Partial" in actual:
            return "invoke"
        return
    if name.startswith("#") and name not in ("#value", "#tuple"):
        if actual.startswith("#") and actual.split("::")[-1].lstrip("#") == name.split("::")[-1].lstrip("#"):
            return "record"
        return
    if actual in ("#value", "#tuple"):
        return "pack" if actual == name else None
    if actual == "PtrMetadata" and name == "len":
        return "invoke"
    if actual == name or actual.endswith("::"+name) or name.endswith("::"+actual):
        return "invoke"
    if "::" in name:
        owner, method = name.rsplit("::",1)
        if actual.endswith("::"+method) and (actual.startswith("<"+owner+" as ") or
                                             actual.endswith(f"<impl {owner}>::{method}")):
            return "invoke"


conversions = {
    "ok": ("Except ε β", "r.toOption", "match r with | .ok x => some x | .error _ => none"),
    "is_ok": ("Except ε β", "r.toOption.isSome", "match r with | .ok _ => true | .error _ => false"),
    "is_err": ("Except ε β", "r.toOption.isNone", "match r with | .ok _ => false | .error _ => true"),
    "is_some": ("Option β", "r.isSome", "match r with | some _ => true | none => false"),
    "is_none": ("Option β", "r.isNone", "match r with | some _ => false | none => true"),
    "not": ("Bool", "!r", "decide (r = false)"),
}


def theorem(kind, spec, code):
    name, want = spec
    op, got, aliases = code

    def address(s):
        if not s.startswith("@"):
            return quote(s)
        reg, dot, suffix = s[1:].partition(".")
        return f"(r{reg} ++ {quote(dot+suffix)})" if dot else "r"+reg

    lets = "".join(f"let r{reg} := {address(src)}; " for reg,src in aliases)
    if kind == "test":
        def val(s):
            if s.isdecimal():
                return "("+s+" : Int)"
            if s.endswith("#len"):
                return "(Int.ofNat (bytes "+address(s[:-4])+").length)"
            return "(n "+address(s)+")"

        cmp = {"Eq":"=", "Ne":"≠", "Lt":"<", "Gt":">", "Le":"≤", "Ge":"≥"}
        x,y = map(val,got)
        a,b = map(val,want)
        actual = {"Eq":f"{x} == {y}", "Ne":f"{x} != {y}", "Lt":f"decide ({x} < {y})",
                  "Gt":f"decide ({y} < {x})", "Le":f"!decide ({y} < {x})",
                  "Ge":f"!decide ({x} < {y})"}[op.split(":")[1]]
        return (("(n : String → Int) " if "(n " in (x+y+a+b) else "") +
                ("(bytes : String → List UInt8) " if "#len" in str(spec) else "") +
                f": ({lets}{actual}) = true ↔ {a} {cmp[name]} {b} := by simp")
    if kind == "record":
        expected = ", ".join(f"({quote(k)}, read {quote(v)})" for k,v in (x.split("=",1) for x in want))
        fields = ", ".join(f"({quote(k)}, {address(v)})" for k,v in got)
        return (f"{{α : Type}} (read : String → α) : ({lets}[{fields}] : List (String × String)).map "
                f"(fun (k,v) => (k,read v)) = [{expected}] := by rfl")
    operands = "[" + ", ".join("read "+quote(s) for s in want) + "]"
    loaded = f"({lets}[{', '.join(map(address,got))}] : List String).map read"
    inputs = "{α : Type} (read : String → α)"
    if kind == "convert":
        callee, adapter = op.rsplit("@", 1)
        ty, projection, _ = conversions[adapter]
        _, _, expected = conversions[name.rsplit("@",1)[1]]
        params = "{ε β : Type} " if "ε" in ty else "{β : Type} " if "β" in ty else ""
        call = f"call {quote(callee)}"
        return (f"{inputs} {params}(call : String → List α → {ty}) :\n"
                f"    (let xs := {loaded}; let r := {call} xs; (xs, {projection})) =\n"
                f"    (let r := {call} {operands}; ({operands}, {expected})) := by\n"
                f"  change ({operands}, let r := {call} {operands}; {projection}) = _\n"
                f"  cases h : {call} {operands} <;> rfl")
    if kind == "pack":
        return f"{inputs} : {loaded} = {operands} := by rfl"
    return (f"{inputs} {{β : Type}} (call : String → List α → β) :\n"
            f"  observe call {quote(op)} ({loaded}) = ({quote(op)}, {operands}, call {quote(op)} {operands}) := by rfl")


def validate(arch, files, out, checked):
    tables = declarations(out/(arch+".types"))
    layouts = crate_layouts(tables)
    hits, proofs, counts = {}, {}, Counter()
    for path in files:
        text = path.read_text()
        line, last = 1, 0
        for pos, sig, body in bodies(text):
            spec = rust(sig) if "closure@" in sig else declared(sig, tables[path.stem])
            if not spec:
                continue
            line += text.count("\n", last, pos)
            last = pos
            key = path.name, line, sig
            if key in checked:
                continue
            try:
                code = mir(sig, body, instructions(body), tables[path.stem], layouts, "@" in spec[0])
            except (IndexError, KeyError):
                continue
            if not code or not (kind := action(spec[0], code[0])):
                continue
            if any(x.startswith("$") and x[1:].isupper() for x in spec[1]):
                continue
            claim = theorem(kind, spec, code)
            hits[key] = "binding_"+kind, proofs.setdefault(claim, f"binding_{len(proofs)}")
            counts[kind] += 1
    # Files::prepare no longer converts a failed Slot::new to None.
    # The two explicit result branches are checked by link_parents.
    # The sum callback also maps read and length errors, now checked by SumPath.
    # whoArg compares the full line directly. The /dev/ prefix is now
    # stripped once before scanning, with a value proof instead of a call trace.
    if not any(sig.startswith("fn who::{closure#3}(") and family=="strip"
               for (_, _, sig), (family, _) in checked.items()):
        raise ValueError("missing who terminal prefix proof")
    # uptime now calls parse_proc_loadavg directly. UsersPath checks both
    # failure edges in place of the removed Option::and_then callback.
    if not any(sig.startswith("fn login::uptime(") and owner==("consoletools","uptime")
               for (_, _, sig), owner in checked.items()):
        raise ValueError("missing uptime load input proof")
    # TZif now defaults to type zero directly, eliminating the first()
    # fallback call. Both transition comparisons must have operand proofs.
    if sum('::resolve_ref::{closure#' in sig and kind=='binding_test'
           for (_, _, sig), (kind, _) in hits.items()) != 2:
        raise ValueError("missing TZif comparison")
    minimum = Counter(invoke=653, test=80, pack=54, record=29, convert=61)
    if minimum - counts:
        raise ValueError(("missing source operand coverage", minimum - counts))
    dest = out/(arch+"-bindings.lean")
    with dest.open("w") as file:
        file.write("""import Std
namespace Checked
def observe {α β : Type} (call : String → List α → β) (name : String) (xs : List α) :=
  (name, xs, call name xs)

""")
        for claim, proof in proofs.items():
            file.write(f"theorem {proof} {claim}\n#print axioms {proof}\n")
    check_lean(dest, proofs.values())
    print(arch, len(hits), "source operand checks", counts, len(proofs), "certificates")
    return hits
